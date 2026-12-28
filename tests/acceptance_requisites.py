"""Private-network Salt CLI requisites and refusal acceptance, synthetic RAC only.

Use the Salt Python with the wheel on PYTHONPATH. Set ONEC_HOST_NETNS before
entering the private network namespace. No arguments or external SLS inputs.
"""

import inspect
import json
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

from acceptance import SOURCE, VERSION, isolated, prepare, wheel_environment

REQUISITES = ("require", "onchanges", "watch")
IDS = [SOURCE, *(f"abcdef0{i}-1234-4321-8123-123456789abc" for i in range(1, 4))]
VALUES = ["Lab", "21", "22", "23"]


def fake_rac():
    """Standalone script body. Record attempts separately from persisted values."""
    import json
    import sys
    from pathlib import Path

    base = Path(__file__).resolve().parents[2]
    ids = (base / "ids").read_text().splitlines()
    auth = json.loads((base / "pillar/fixture.sls").read_text())["onec"]["credentials"][
        "fixture"
    ]
    mode, verb, *flags, endpoint = sys.argv[1:]
    assert mode in ("cluster", "server") and verb in ("info", "update")
    assert endpoint == "localhost:1545"
    i = 0 if mode == "cluster" else ids.index(flags[1].removeprefix("--server="))
    assert (i == 0) == (mode == "cluster")
    with (base / "events").open("a") as log:
        print(verb, i, file=log)
    expected = ["--cluster=" + ids[0]]
    if i:
        expected.append("--server=" + ids[i])
    if i or verb == "update":
        scope = "cluster" if i else "agent"
        expected.extend(
            [f"--{scope}-user=FixtureAdmin", f"--{scope}-pwd=" + auth["password"]]
        )
    path = base / f"state-{i}"
    field = "connections-limit" if i else "name"
    if verb == "info":
        assert flags == [*expected, "--get-data-version"]
        if not i and (base / "fail-read").exists():
            print("access denied:", auth["password"], file=sys.stderr)
            sys.exit(1)
        print(mode, ":", ids[i])
        print(field, ":", path.read_text() if path.exists() else ("10" if i else "old"))
        print("data-version :", "bb" if path.exists() else "aa")
        return
    value = str(20 + i) if i else "Lab"
    assert not path.exists() and flags == [
        *expected,
        "--data-version=aa",
        f"--{field}={value}",
    ]
    if not i and (base / "refuse").exists():
        # A concurrent operator commits the desired value. The caller was denied.
        path.write_text(value)
        with (base / "events").open("a") as log:
            print("peer", i, file=log)
        print(
            "agent administrator is not authenticated:",
            auth["password"],
            file=sys.stderr,
        )
        sys.exit(1)
    path.write_text(value)


def batch_rac():
    return "#!/usr/bin/env python3\n" + inspect.getsource(fake_rac) + "\nfake_rac()\n"


def setup(root, token):
    (root / "pillar/top.sls").write_text("base:\n  '*':\n    - fixture\n")
    entry = {"user": "FixtureAdmin", "password": token}
    (root / "pillar/fixture.sls").write_text(
        json.dumps({"onec": {"credentials": {"fixture": entry}}})
    )
    (root / "ids").write_text("\n".join(IDS))
    rac = root / "platform" / VERSION / "rac"
    rac.parent.mkdir(parents=True)
    rac.write_text(batch_rac())
    rac.chmod(0o700)
    (root / "sls/batch.sls").write_text(batch_sls())


def batch_sls():
    states = {
        "source": {
            "onec_cluster.managed": [
                {"cluster": SOURCE},
                {"agent_auth": "fixture"},
                {"settings": {"name": "Lab"}},
            ]
        }
    }
    for i, req in enumerate(REQUISITES, 1):
        states[req + "-worker"] = {
            "onec_server.managed": [
                {"cluster": SOURCE},
                {"server": IDS[i]},
                {"auth": "fixture"},
                {"settings": {"connections_limit": 20 + i}},
                {req: [{"onec_cluster": "source"}]},
            ]
        }
    return json.dumps(states)


def exercise(root):
    cli = prepare(root, "batch")
    env = wheel_environment(root)
    token = secrets.token_hex(24)
    setup(root, token)
    states = json.loads(batch_sls())
    events = root / "events"
    events.touch()
    paths = [root / f"state-{i}" for i in range(4)]

    def run(*args, failure=False):
        before = {p: p.stat().st_size for p in root.rglob("log_file*") if p.is_file()}
        proc = subprocess.run(
            [*cli, *args], cwd=root, env=env, capture_output=True, timeout=120
        )
        logs = [p for p in root.rglob("log_file*") if p.is_file()]
        assert any(p.stat().st_size > before.get(p, 0) for p in logs), (
            "Salt debug log did not grow for this invocation"
        )
        for data in (proc.stdout, proc.stderr, *(p.read_bytes() for p in logs)):
            assert token.encode() not in data, "Pillar canary leaked"
        assert proc.returncode == (2 if failure else 0), (args[0], proc.returncode)
        result = json.loads(proc.stdout)["local"]
        assert token not in json.dumps(result), "Pillar canary in Salt result"
        return result

    shown = run("state.show_sls", "batch")
    assert set(shown) == set(states) and not events.read_bytes()
    for req in REQUISITES:
        assert {req: [{"onec_cluster": "source"}]} in shown[req + "-worker"][
            "onec_server"
        ]

    plan, changed, ok, failed = (
        (None, True),
        (True, True),
        (True, False),
        (False, False),
    )
    # Salt skips onchanges successfully on a failed prerequisite; it must not
    # even read that worker. Without mod_watch, watch behaves like require.
    blocked = [failed, failed, ok, failed]
    for scenario, expected, writes, stored in [
        ("dry", [plan] * 4, [], []),
        ("apply", [changed] * 4, [0, 1, 2, 3], [0, 1, 2, 3]),
        ("noop-plan", [ok] * 4, [], [0, 1, 2, 3]),
        ("repeat", [ok] * 4, [], [0, 1, 2, 3]),
        ("drift", [ok, changed, ok, changed], [1, 3], [0, 1, 3]),
        ("fail-read", blocked, [], [0, 1, 3]),
        ("refuse", blocked, [0], [0]),
    ]:
        if scenario == "drift":
            for path in paths[1:]:
                path.unlink()
        if scenario == "fail-read":
            (root / scenario).touch()
        if scenario == "refuse":
            (root / "fail-read").unlink()
            for path in paths:
                path.unlink(missing_ok=True)
            (root / scenario).touch()
        events.write_text("")
        dry = scenario in ("dry", "noop-plan")
        results = run(
            "state.apply", "batch", f"test={dry}", failure=expected == blocked
        )
        assert len(results) == len(states)
        for name, (status, diff) in zip(states, expected, strict=True):
            module = "onec_cluster" if name == "source" else "onec_server"
            item = results[f"{module}_|-{name}_|-{name}_|-managed"]
            assert item["name"] == name and isinstance(item["comment"], str)
            assert item["result"] is status and isinstance(item["changes"], dict), (
                scenario,
                name,
            )
            assert bool(item["changes"]) == diff, (scenario, name)
            if name != "source" and expected == blocked and "__state_ran__" in item:
                assert item["__state_ran__"] is False, (scenario, name)
            if name == "source" and status is False:
                code = (
                    "RAC_ACCESS_DENIED" if scenario == "fail-read" else "RAC_AUTH_AGENT"
                )
                assert code in item["comment"], (scenario, code)
        calls = events.read_text().splitlines()
        attempts = [int(c.split()[1]) for c in calls if c.startswith("update ")]
        assert sorted(attempts) == writes, (scenario, attempts)
        if 0 in writes:
            assert attempts[0] == 0
        assert [p.read_text() if p.exists() else None for p in paths] == [
            value if i in stored else None for i, value in enumerate(VALUES)
        ], scenario
        if scenario == "refuse":
            # A definitive refusal may short-circuit reconciliation. Independently
            # confirm the matching peer value even when there was no internal read.
            assert calls[:3] == ["info 0", "update 0", "peer 0"]
            assert all(c == "info 0" for c in calls[3:])
            assert run("onec_cluster.info", "cluster=" + SOURCE) == {
                "cluster": SOURCE,
                "name": "Lab",
                "data_version": "bb",
                "settings": {"name": "Lab"},
            }
            assert events.read_text().splitlines() == [*calls, "info 0"]
        elif scenario == "fail-read":
            assert calls == ["info 0"]
        else:
            reads = {i for i in range(4) if f"info {i}" in calls}
            assert reads == (
                {0, 1, 2, 3} if scenario in ("dry", "apply") else {0, 1, 3}
            )
        print(scenario, "update attempts", attempts, "canary clean", flush=True)


if __name__ == "__main__":
    isolated()
    if len(sys.argv) != 1:
        raise SystemExit("No external inputs accepted")
    with tempfile.TemporaryDirectory() as work:
        exercise(Path(work).resolve())
