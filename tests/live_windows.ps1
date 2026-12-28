#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$ApproveReadOnly,
    [Parameter(Mandatory)][string]$SaltRoot,
    [Parameter(Mandatory)][string]$Wheel,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Sha256,
    [Parameter(Mandatory)][string]$BinDir,
    [Parameter(Mandatory)][string]$Ras,
    [Parameter(Mandatory)][guid]$Cluster,
    [Parameter(Mandatory)][string]$ExpectedName,
    [Parameter(Mandatory)][ValidateSet('cp866','cp1251','utf-8','utf-8-sig')][string]$Encoding
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or $env:OS -ne 'Windows_NT') {
    throw 'Use native Windows PowerShell 5.1.'
}
if (-not $ApproveReadOnly) { throw 'Explicit approval required: -ApproveReadOnly' }
if ($Ras -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9.-]*:[1-9][0-9]{0,4}\z' -or
    [int]($Ras.Split(':')[1]) -gt 65535 -or $Cluster -eq [guid]::Empty -or
    [string]::IsNullOrWhiteSpace($ExpectedName)) { throw 'Invalid target.' }
if (-not $PSCmdlet.ShouldProcess("$Ras / $Cluster", 'Private wheel loader, inventory and state test=True')) { return }

function Assert-LocalPath([string]$Path) {
    if ($Path -notmatch '\A[A-Za-z]:[\\/]' -or $Path.Substring(2) -match '[:;]|(^|[\\/])\.\.([\\/]|$)' -or
        [IO.DriveInfo]::new($Path.Substring(0, 1)).DriveType -ne 'Fixed') {
        throw 'Use an absolute local path on a fixed drive.'
    }
    $item = Get-Item -LiteralPath $Path -Force
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point.' }
        if ($item -is [IO.DirectoryInfo]) { $item = $item.Parent } else { $item = $item.Directory }
    }
}
$smoke = [IO.Path]::Combine($PSScriptRoot, 'smoke_readonly.py')
$python = [IO.Path]::Combine($SaltRoot, 'Scripts\python.exe')
$call = [IO.Path]::Combine($SaltRoot, 'salt-call.exe')
$rac = [IO.Path]::Combine($BinDir, 'rac.exe')
foreach ($path in @($python, $call, $rac, $Wheel, $smoke, $env:LOCALAPPDATA)) {
    Assert-LocalPath $path
}
$work = Join-Path $env:LOCALAPPDATA ('onec-' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $work) { throw 'Workspace already exists.' }
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
    $sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
[void][IO.Directory]::CreateDirectory($work, $acl)
try {
    $actual = Get-Acl -LiteralPath $work
    if (-not $actual.AreAccessRulesProtected -or @($actual.Access).Count -ne 1 -or
        $actual.Access[0].IdentityReference.Translate([Security.Principal.SecurityIdentifier]) -ne $sid) {
        throw 'Private ACL required.'
    }
    $request = @{
        call=$call; smoke=$smoke; wheel=$Wheel; sha256=$Sha256; bin_dir=$BinDir
        ras=$Ras; cluster=$Cluster.ToString(); name=$ExpectedName; encoding=$Encoding.ToLowerInvariant()
    } | ConvertTo-Json -Compress
    $driver = @'
import ast
import hashlib
import importlib.metadata as metadata
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from uuid import UUID


def require(ok, message):
    if not ok:
        raise ValueError(message)


def validate(ras, uid, name):
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*:[1-9][0-9]{0,4}", ras)
            and int(ras.split(":")[1]) <= 65535, "Invalid RAS")
    require(UUID(uid).int and name.strip() and name.isprintable(), "Invalid identity")


def config(root, bin_dir, ras, encoding):
    cfg = {
        "id": root.name, "root_dir": str(root), "file_client": "local",
        "minion_id_caching": False, "test": True, "fileserver_backend": ["roots"],
        "ext_pillar": [], "winrepo_remotes": [], "winrepo_remotes_ng": [],
        "file_roots": {"base": [str(root / "sls")]},
        "pillar_roots": {"base": [str(root / "pillar")]},
        "onec": {"bin_dir": bin_dir, "ras": ras, "encoding": encoding},
    }
    for key in ("pki_dir", "sock_dir", "cachedir", "extension_modules", "pidfile",
                "log_file", "key_logfile", "winrepo_dir", "winrepo_dir_ng"):
        cfg[key] = str(root / key)
    return cfg


def verify_config(expected, actual):
    for key, value in expected.items():
        require(actual.get(key) == value, "Unexpected Salt option: " + key)


def unpack(wheel, digest, site):
    from io import BytesIO
    from zipfile import ZipFile

    match = re.fullmatch(r"saltext_onec-([A-Za-z0-9.+!_]+)-py3-none-any\.whl", wheel.name)
    require(match, "Expected a pure saltext-onec wheel")
    data = wheel.read_bytes()
    require(hashlib.sha256(data).hexdigest() == digest.lower(), "Wheel SHA-256 mismatch")
    info = "saltext_onec-" + match[1] + ".dist-info/"
    # This project has no scripts, native libraries or dependency installation.
    # Extract the pinned bytes only, never run pip, a build backend or .pth files.
    site.mkdir()
    with ZipFile(BytesIO(data)) as archive:
        for entry in archive.infolist():
            path = entry.filename
            require((path.startswith(info) or path.startswith("saltext/onec/"))
                    and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+!-]*", part)
                            and not part.endswith(".") for part in path.split("/")),
                    "Unexpected wheel member")
            dest = site / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as stream:
                stream.write(archive.read(entry))
    dist, = metadata.distributions(path=[str(site)])
    require(dist.name == "saltext-onec" and dist.version == match[1], "Unexpected distribution")
    require([(e.group, e.name, e.value) for e in dist.entry_points] ==
            [("salt.loader", "onec", "saltext.onec")], "Wrong Salt entry point")
    return dist.version


def verify_loader(folder, actual):
    expected = set()
    for path in folder.glob("onec*.py"):
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.FunctionDef) and not node.name.startswith("_"):
                name = "list" if node.name == "list_" else node.name
                expected.add(f"{path.stem}.{name}")
    require(expected and isinstance(actual, list) and set(actual) == expected,
            "Salt loader mismatch: " + folder.name)
    print(folder.name, len(expected), flush=True)


def salt_call(exe, conf, fn, *args):
    proc = subprocess.run(
        [exe, "--local", "-c", str(conf), "--retcode-passthrough", "--out=json", fn, *args],
        shell=False, stdin=subprocess.DEVNULL, capture_output=True, timeout=180,
    )
    require(proc.returncode == 0, f"{fn}: Salt exit {proc.returncode}")
    reply = json.loads(proc.stdout)
    require(isinstance(reply, dict) and set(reply) == {"local"}, f"{fn}: invalid Salt reply")
    return reply["local"]


def plan(call, uid, name, lock):
    target = "cluster=" + uid
    before = call("onec_cluster.info", target)
    proposed = "onec-qualification-plan"
    require(isinstance(before, dict) and before.get("cluster") == uid
            and before.get("name") == name and name != proposed
            and "data_version" in before and (before["data_version"] is None
                or (isinstance(before["data_version"], str) and before["data_version"])),
            "Unexpected cluster identity or version")
    require(not lock.exists(), "Unexpected writer file before plan")
    args = (target, "settings=" + json.dumps({"name": proposed}), "write_policy=strict", "test=True")
    diff = {"name": {"old": name, "new": proposed}}
    try:
        preview = call("onec_cluster.update", *args)
        if before["data_version"] is None:
            require(isinstance(preview, dict) and preview.get("plan_only") is True
                    and preview == {**diff, "plan_only": True}, "Expected a preview-only rename")
        else:
            require(preview == diff, "Unexpected execution dry-run result")
        data = call("state.single", "onec_cluster.managed", "name=qualification", *args)
    finally:
        require(call("onec_cluster.info", target) == before and not lock.exists(),
                "Snapshot or writer file changed during plan")
    key = "onec_cluster_|-qualification_|-qualification_|-managed"
    require(isinstance(data, dict) and set(data) == {key} and isinstance(data[key], dict)
            and data[key].get("result", False) is None
            and (before["data_version"] is not None or
                 str(data[key].get("comment", "")).startswith("RAC_VERSION_REQUIRED:"))
            and data[key].get("changes") == diff,
            "Unexpected Salt dry-run result")


def qualify(call, package, request, conf, lock):
    require(call("config.get", "id") == conf.parent.name, "Not the private minion")
    verify_loader(package / "modules", call("sys.list_functions", "onec*"))
    verify_loader(package / "states", call("sys.list_state_functions", "onec*"))
    uid, name = request["cluster"], request["name"]
    proc = subprocess.run(
        [sys.executable, "-I", "-B", request["smoke"], "--salt-call", request["call"],
         "--config-dir", str(conf), "--cluster", uid, "--expected-name=" + name],
        shell=False, stdin=subprocess.DEVNULL, timeout=2400,
    )
    require(proc.returncode == 0, "Read-only smoke failed")
    plan(call, uid, name, lock)
    print("Dry-run verified: unchanged cluster snapshot and no writer file")


def main():
    from functools import partial
    from importlib.util import find_spec

    require(os.name == "nt" and sys.version_info >= (3, 10), "Windows Salt Python 3.10+ required")
    root = Path(__file__).resolve().parent
    os.chdir(root)
    request = json.loads((root / "request.json").read_text(encoding="utf-8"))
    validate(request["ras"], request["cluster"], request["name"])
    site, conf = root / "site", root / "conf"
    for folder in (conf, root / "pillar", root / "sls", root / "cachedir"):
        folder.mkdir()
    for key in list(os.environ):
        if key.startswith(("PYTHON", "SALT_")):
            del os.environ[key]
    os.environ.update(PYTHONPATH=str(site), PYTHONDONTWRITEBYTECODE="1",
                      PYTHONNOUSERSITE="1", PYTHONIOENCODING="utf-8",
                      SALT_CONFIG_DIR=str(conf), TEMP=str(root), TMP=str(root))
    require(not find_spec("saltext") or not find_spec("saltext.onec"), "Existing saltext.onec")
    version = unpack(Path(request["wheel"]), request["sha256"], site)
    sys.path.insert(0, str(site))
    import salt.config
    import salt.version
    import saltext.onec

    package = site / "saltext" / "onec"
    require(Path(saltext.onec.__file__).resolve() == package / "__init__.py",
            "Wheel import shadowed")
    cfg = config(root, request["bin_dir"], request["ras"], request["encoding"])
    path = conf / "minion"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    verify_config(cfg, salt.config.minion_config(str(path), ignore_config_errors=False))
    print("Salt", salt.version.__version__, "saltext-onec", version,
          "SHA256", request["sha256"], flush=True)
    qualify(partial(salt_call, request["call"], conf), package, request, conf,
            root / "cachedir" / "onec-writer.lock")


if __name__ == "__main__":
    main()

'@
    $scriptFile = Join-Path $work 'qualify.py'
    [IO.File]::WriteAllText($scriptFile, $driver)
    [IO.File]::WriteAllText((Join-Path $work 'request.json'), $request)
    Push-Location -LiteralPath $work
    try {
        & $python -I -B $scriptFile
        if ($LASTEXITCODE -ne 0) { throw 'Windows qualification failed.' }
    } finally { Pop-Location }
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
