"""Offline wheel replacement and rollback, never an install into either input Python.

Require a private loopback-only network and ONEC_HOST_NETNS from the host.
Use trusted local wheels and their separately reviewed docs/api.md files.
"""

import argparse
import hashlib
import inspect
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile

from acceptance import environment, isolated, prepare

LOADERS = {"modules": "sys.list_functions", "states": "sys.list_state_functions"}
IDENTITY = """
import json,sys,sysconfig
print(json.dumps([sys.prefix, sys.base_prefix, sys.version, sysconfig.get_path('purelib')]))
"""


def inspect_package():
    """Run in a fresh Salt Python, importing only installed modules, never examples."""
    import inspect
    import json
    import sys
    from importlib import import_module, metadata
    from pathlib import Path
    from pkgutil import iter_modules

    import saltext.onec as package

    site = Path(sys.argv[1])
    dist = metadata.distribution("saltext-onec")
    assert dist.locate_file("").resolve() == site
    assert Path(package.__file__).resolve().is_relative_to(site)
    actual = []
    for kind in ("modules", "states"):
        group = import_module("saltext.onec." + kind)
        for item in iter_modules(group.__path__):
            if not item.name.startswith("onec"):
                continue
            mod = import_module(group.__name__ + "." + item.name)
            assert Path(mod.__file__).resolve().is_relative_to(site)
            assert mod.__virtualname__ == item.name
            aliases = getattr(mod, "__func_alias__", {})
            assert not aliases or aliases == {"list_": "list"} and hasattr(mod, "list_")
            for key, fn in inspect.getmembers(mod, inspect.isfunction):
                if key.startswith("_") or fn.__module__ != mod.__name__:
                    continue
                name = aliases.get(key, key)
                actual.append(f"{kind}.{item.name}.{name}{inspect.signature(fn)}")
    print(json.dumps([dist.version, sorted(actual)]))


def snapshot(root, wheel, digest, api):
    assert re.fullmatch(r"saltext_onec-[^-]+-py3-none-any\.whl", wheel.name)
    assert re.fullmatch("[0-9a-fA-F]{64}", digest)
    assert wheel.is_file() and api.is_file()
    data = wheel.read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest.lower(), "Wheel hash mismatch"
    copy = root / wheel.name
    with copy.open("xb") as stream:
        stream.write(data)
    # Contract lines are data, not Python, shell commands or SLS input.
    lines = sorted(
        line
        for line in api.read_text(encoding="utf-8").splitlines()
        if line.startswith(("modules.", "states."))
    )
    names = {line.partition("(")[0] for line in lines}
    assert len(names) == len(lines) and all(
        any(line.startswith(k + ".") for line in lines) for k in LOADERS
    )
    return copy, digest.lower(), lines


def check_files(site, wheel):
    with ZipFile(wheel) as archive:
        files = [p for p in archive.namelist() if p.endswith(".py")]
        installed = {p.relative_to(site).as_posix() for p in site.rglob("*.py")}
        assert files and len(files) == len(installed) and set(files) == installed
        for name in files:
            path = site / name
            assert path.resolve() == path and path.read_bytes() == archive.read(name), (
                name
            )


def cycle(root, args):
    env = environment(root)
    env["PIP_CONFIG_FILE"] = os.devnull
    pip = args.pip_python.absolute()  # Do not resolve a venv's interpreter symlink.
    salt = args.salt_python.absolute()
    assert not pip.samefile(salt), "Use a separate non-onedir pip Python"
    cli = prepare(root, "upgrade", salt)
    base = snapshot(root, args.base_wheel, args.base_sha256, args.base_api)
    candidate = snapshot(
        root, args.candidate_wheel, args.candidate_sha256, args.candidate_api
    )
    assert base[0].name.split("-")[1] != candidate[0].name.split("-")[1]

    def run(*cmd, site=None):
        child = env if site is None else dict(env, PYTHONPATH=str(site))
        return subprocess.check_output(cmd, cwd=root, env=child, timeout=120, text=True)

    def identity(python):
        return json.loads(run(python, "-I", "-B", "-c", IDENTITY))

    pip_prefix, pip_base, pip_version, _ = identity(pip)
    salt_prefix, salt_base, _, _ = identity(salt)
    assert salt_prefix == salt_base and not Path(pip_base).samefile(salt_base)
    run(salt, "-I", "-B", "-c", "import salt.scripts")
    venv = root / "venv"
    assert not venv.exists() and venv != Path(pip_prefix).resolve()
    run(pip, "-I", "-B", "-m", "venv", "--without-pip", venv)
    target = venv / "bin/python"
    assert (venv / "pyvenv.cfg").is_file() and not target.samefile(salt)
    for step, (wheel, digest, contract) in zip(
        ("baseline", "upgrade", "rollback"), (base, candidate, base), strict=True
    ):
        # Check the effective prefix before every pip invocation. The venv's
        # interpreter may itself be a symlink to the installer's base binary.
        prefix, base_prefix, version, purelib = identity(target)
        assert Path(prefix).resolve() == venv and venv != Path(base_prefix).resolve()
        assert base_prefix == pip_base and version == pip_version
        site = Path(purelib).resolve(strict=True)
        assert site.is_relative_to(venv) and site != venv
        assert hashlib.sha256(wheel.read_bytes()).hexdigest() == digest
        run(
            pip,
            "-I",
            "-B",
            "-m",
            "pip",
            "--isolated",
            "--require-virtualenv",
            "--disable-pip-version-check",
            "--python",
            target,
            "install",
            "--no-index",
            "--no-deps",
            "--no-cache-dir",
            "--no-compile",
            "--only-binary=:all:",
            wheel,
        )
        check_files(site, wheel)
        probe = inspect.getsource(inspect_package) + "\ninspect_package()\n"
        installed_version, signatures = json.loads(
            run(salt, "-c", probe, site, site=site)
        )
        assert installed_version == wheel.name.split("-")[1]
        assert signatures == contract, (step, "API signature mismatch")
        for kind, method in LOADERS.items():
            expected = {
                line.split(".", 1)[1].partition("(")[0]
                for line in contract
                if line.startswith(kind + ".")
            }
            actual = json.loads(run(*cli, method, "onec*", site=site))["local"]
            assert isinstance(actual, list) and sorted(actual) == sorted(expected), (
                step,
                kind,
                set(actual) ^ expected,
            )
            print(step, installed_version, kind, len(actual), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for step in ("base", "candidate"):
        parser.add_argument(f"--{step}-wheel", type=Path, required=True)
        parser.add_argument(f"--{step}-sha256", required=True)
        parser.add_argument(f"--{step}-api", type=Path, required=True)
    parser.add_argument("--pip-python", type=Path, required=True)
    parser.add_argument("--salt-python", type=Path, required=True)
    args = parser.parse_args()
    isolated()
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        cycle(root, args)
    assert not root.exists()
    print("Upgrade and rollback verified; disposable venv removed")


if __name__ == "__main__":
    main()
