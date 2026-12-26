"""Salt service settings and profile lifecycle inside an isolated Linux lab."""

import base64
import json
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from saltext.onec.clients.rac import RacClient
from saltext.onec.modules import onec_cluster, onec_counter, onec_profile, onec_server
from saltext.onec.modules import onec_service_setting as svc
from saltext.onec.utils.parser import rows as parse_rows
from saltext.onec.utils.transport import SettingsError, VersionConflict

if not __debug__ or os.getuid() == 0 or os.getenv("ONEC_DISPOSABLE") != "yes":
    raise SystemExit("Non-root disposable unit and assertions required")
if socket.if_nameindex() != [(1, "lo")] or os.stat("/proc/self/ns/net").st_ino == int(
    os.environ["ONEC_HOST_NETNS"]
):
    raise SystemExit("Isolated network required")
for port in (1540, 1541, 2545):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))
os.umask(0o077)
with tempfile.TemporaryDirectory(dir="/tmp") as td:
    os.chdir(td)
    os.environ.update(HOME=td, TMPDIR=td)
    root = Path(td)
    B = Path(os.environ["ONEC_BIN"])
    ep = "127.0.0.1:2545"
    (root / "agent").mkdir()
    opts = {"cachedir": td, "onec": {"bin_dir": str(B), "ras": ep, "timeout": 10}}
    onec_cluster.__opts__ = onec_server.__opts__ = opts
    agent = subprocess.Popen(
        [
            str(B / "ragent"),
            "-d",
            str(root / "agent"),
            "-port",
            "1540",
            "-regport",
            "1541",
            "-range",
            "1560:1591",
        ]
    )
    ras = subprocess.Popen([str(B / "ras"), "cluster", "--port=2545", "localhost:1540"])
    try:
        for attempt in range(25):
            assert agent.poll() is None and ras.poll() is None
            try:
                rows = onec_cluster.list_()
                if len(rows) == 1:
                    C = rows[0]["cluster"]
                    servers = onec_server.list_(C)
                    if len(servers) == 1 and servers[0]["status"] == "active":
                        break
            except RuntimeError:
                pass
            time.sleep(1)
        else:
            raise RuntimeError("No cluster")
        S = servers[0]["server"]
        onec_profile.__opts__ = svc.__opts__ = opts
        client = RacClient(opts, {})
        for sub in ("conf", "sls", "pillar"):
            (root / sub).mkdir()
        cfg = {
            "id": "settings-lab",
            "file_client": "local",
            "minion_id_caching": False,
            "file_roots": {"base": [str(root / "sls")]},
            "pillar_roots": {"base": [str(root / "pillar")]},
            "onec": opts["onec"],
        }
        for key in (
            "cachedir",
            "pki_dir",
            "sock_dir",
            "log_file",
            "pidfile",
            "extension_modules",
        ):
            cfg[key] = str(root / key)
        (root / "conf/minion").write_text(json.dumps(cfg))

        def stale(args):
            try:
                client.run([*args, "--cluster=" + C])
            except VersionConflict:
                print("Native version conflict", args[0], args[1])
            else:
                raise AssertionError("RAC accepted stale version")

        def inventory():
            return [
                client.run(["profile", "list", "--cluster=" + C, "--get-data-version"]),
                svc.snapshot("cluster", C),
                svc.snapshot("server", C, S),
            ]

        def run(phase, states):
            (root / "sls/check.sls").write_text(json.dumps(states))
            before = inventory()
            for test, changed in [(True, True), (False, True), (False, False)]:
                p = subprocess.run(
                    [
                        "/usr/bin/salt-call",
                        "--local",
                        "-c",
                        str(root / "conf"),
                        "--retcode-passthrough",
                        "--out=json",
                        "state.apply",
                        "check",
                        "test=" + str(test),
                    ],
                    capture_output=True,
                    timeout=85,
                )
                result = json.loads(p.stdout)["local"]
                assert (
                    isinstance(result, dict)
                    and len(result) == len(states)
                    and {x["__id__"] for x in result.values()} == set(states)
                ), result
                assert p.returncode == 0 and all(
                    x["result"] is (None if test else True)
                    and bool(x["changes"]) == changed
                    for x in result.values()
                ), result
                after = inventory()
                if test or not changed:
                    assert before == after
                else:
                    assert after != before
                before = after
                print(
                    phase,
                    "dry" if test else "apply" if changed else "repeat",
                    "changes",
                    sum(bool(x["changes"]) for x in result.values()),
                )

        def decl(fn, **kw):
            return {fn: [{k: v} for k, v in kw.items()]}

        def service(scope, action, **kw):
            if scope == "server":
                kw["server"] = S
            return decl(
                "onec_service_setting." + action,
                scope=scope,
                service=18,
                infobase_name="ERP",
                **kw,
            )

        assert not inventory()[0].strip() and not any(
            x["settings"] for x in inventory()[1:]
        )
        run(
            "create",
            {
                "deny": decl("onec_profile.present", cluster=C),
                "cluster": service(
                    "cluster",
                    "present",
                    settings={"number_of_days_before_data_transfer": 7},
                ),
                "server": service(
                    "server", "present", settings={"max_service_data_size": 1073741824}
                ),
            },
        )
        initial = inventory()
        assert initial[1]["settings"][0]["number_of_days_before_data_transfer"] == "7"
        assert initial[2]["settings"][0]["max_service_data_size"] == "1073741824"
        for category, entry, args in [
            ("app", "dummy", ["--name=dummy", "--wild=/nonexistent/client"]),
            (
                "directory",
                "/docs",
                [
                    "--alias=/docs",
                    "--physicalPath=" + td,
                    "--allowedRead=yes",
                    "--allowedWrite=no",
                ],
            ),
        ]:
            v = onec_profile.info("deny", C)["data_version"]
            client.run(
                [
                    "profile",
                    "acl",
                    "--name=deny",
                    category,
                    "update",
                    "--cluster=" + C,
                    *args,
                    "--data-version=" + v,
                ]
            )
            snapshot = onec_profile.acl("deny", C, category)
            assert snapshot["entries"] == [entry] and snapshot["data_version"] != v
            if category == "app":
                stale(
                    [
                        "profile",
                        "acl",
                        "--name=deny",
                        category,
                        "remove",
                        "--name=" + entry,
                        "--data-version=" + v,
                    ]
                )
                assert onec_profile.acl("deny", C, category) == snapshot

            try:
                onec_profile.revoke("deny", C, category, entry, entry, v, test=False)
            except SettingsError as e:
                assert "CONFLICT" in str(e)
            else:
                raise AssertionError("stale ACL revocation")
            states = {
                "deny": decl(
                    "onec_profile.acl_absent",
                    category=category,
                    entry=entry,
                    confirm=entry,
                    expected_data_version=snapshot["data_version"],
                )
            }
            if category == "app":
                states.update(
                    cluster=service(
                        "cluster",
                        "managed",
                        settings={
                            "number_of_days_for_request_statistics_accumulation": 13
                        },
                    ),
                    server=service(
                        "server",
                        "managed",
                        settings={"service_data_access_speed": "low"},
                    ),
                )
            run("revoke " + category, states)
            assert not onec_profile.acl("deny", C, category)["entries"]
        updated = inventory()
        for pos, mode, flags, change in [
            (
                1,
                "service-setting-cluster",
                [],
                "--number-of-days-before-data-transfer=9",
            ),
            (
                2,
                "service-setting-server",
                ["--server=" + S],
                "--service-data-access-speed=high",
            ),
        ]:
            version = "--data-version=" + initial[pos]["data_version"]
            assert initial[pos]["data_version"] != updated[pos]["data_version"]
            uid = "--setting=" + updated[pos]["settings"][0]["setting"]
            stale([mode, "update", *flags, uid, change, version])
            stale([mode, "remove", *flags, uid, version])
            stale(
                [
                    mode,
                    "insert",
                    *flags,
                    "--service=18",
                    "--infobase-name=Another",
                    version,
                ]
            )
            assert inventory() == updated

        for pos in (1, 2):
            item = updated[pos]["settings"][0]
            assert (
                item["active"] == "no"
                and item["setting"] == initial[pos]["settings"][0]["setting"]
            )
            if pos == 1:
                assert (
                    item["number_of_days_before_data_transfer"] == "7"
                    and item["number_of_days_for_request_statistics_accumulation"]
                    == "13"
                )
            else:
                assert (
                    item["max_service_data_size"] == "1073741824"
                    and item["service_data_access_speed"] == "low"
                )
        # Always use synthetic checksums in an isolated profile never assigned to an IB.
        digest = base64.b64encode(bytes(range(32))).decode("ascii")
        for category in ("module", "addin"):
            ver = onec_profile.info("deny", C)["data_version"]
            kw = {
                "category": category,
                "entry": "tool",
                "confirm": "tool",
                "expected_data_version": ver,
                "digest": digest,
            }
            if category == "module":
                run("grant module", {"deny": decl("onec_profile.acl_present", **kw)})
            else:
                assert onec_profile.ensure_hash("deny", C, test=False, **kw)
                assert not onec_profile.ensure_hash("deny", C, test=False, **kw)
            snap = onec_profile.acl("deny", C, category)
            assert snap["entries"] == ["tool"] and digest not in str(snap)
            assert onec_profile.revoke(
                "deny", C, category, "tool", "tool", snap["data_version"], test=False
            )
        for category, args in [
            ("com", ["--id=" + S]),
            ("inet", ["--url=https://example.invalid", "--port=443"]),
        ]:
            ver = onec_profile.info("deny", C)["data_version"]
            client.run(
                [
                    "profile",
                    "acl",
                    "--name=deny",
                    category,
                    "update",
                    "--name=tool",
                    *args,
                    "--cluster=" + C,
                    "--data-version=" + ver,
                ]
            )
            snap = onec_profile.acl("deny", C, category)
            assert snap["entries"] == ["tool"]
            assert onec_profile.revoke(
                "deny", C, category, "tool", "tool", snap["data_version"], test=False
            )
        print("All ACL categories verified; no IB assigned")
        onec_counter.__opts__ = opts
        for kind in ["all-selected", "all-but-selected"]:
            selected = {
                "group": "users",
                "filter_type": kind,
                "filter": "test-person",
                "duration": True,
                "collection_time": 60,
            }
            assert onec_counter.ensure("filtered", C, selected, test=False)
            assert onec_counter.update("filtered", C, {"cpu_time": True}, test=False)
            assert not onec_counter.ensure(
                "filtered", C, {**selected, "cpu_time": True}, test=False
            )
            assert onec_counter.remove("filtered", C, "filtered", test=False)
            assert not onec_counter.list_(C)
        print("Both selected counter filters preserved during partial changes")
        # The two list versions may be shared. Refresh between guarded deletes.
        for scope, pos in [("server", 2), ("cluster", 1)]:
            snap = inventory()[pos]
            states = {
                scope: service(
                    scope,
                    "absent",
                    confirm=snap["settings"][0]["setting"],
                    expected_data_version=snap["data_version"],
                )
            }
            if scope == "server":
                states["deny"] = decl(
                    "onec_profile.absent",
                    confirm="deny",
                    expected_data_version=onec_profile.info("deny", C)["data_version"],
                )
            run("remove " + scope, states)
        assert not inventory()[0].strip() and not any(
            x["settings"] for x in inventory()[1:]
        )
        print("PASS: states removed settings and profiles without activation")
        # Scope-wide apply is tested independently after the state lifecycle, never via state.
        old = svc.snapshot("cluster", C)["data_version"]
        created = svc.ensure(
            "cluster",
            C,
            18,
            "ERP",
            {"number_of_days_before_data_transfer": 7},
            test=False,
        )
        before = svc.snapshot("cluster", C)
        stale(["service-setting-cluster", "apply", "--data-version=" + old])
        assert svc.snapshot("cluster", C) == before
        args = (C, [created["created"]], before["data_version"])
        plan = svc.activate_cluster(*args)
        assert plan and svc.snapshot("cluster", C) == before
        assert svc.activate_cluster(*args, test=False) == plan
        assert svc.snapshot("cluster", C)["settings"][0]["active"] == "yes"
        assert not svc.activate_cluster(*args, test=False)
        print(
            "Explicit cluster activation: plan, native stale refusal, active=yes, clean repeat"
        )

        # Diagnostic only on the fresh private agent. Never retry server apply.
        if os.getenv("ONEC_PROBE_SERVER_APPLY") == "yes":
            target_ids = set()
            for name in ("ERP", "Peer"):
                inserted = svc.ensure(
                    "server",
                    C,
                    18,
                    name,
                    {"max_service_data_size": 1073741824},
                    server=S,
                    test=False,
                )
                target_ids.add(inserted["created"])
            before = svc.snapshot("server", C, S)
            control = svc.snapshot("cluster", C)["settings"]
            pending = before["settings"]
            assert len(pending) == len(target_ids) == 2
            assert {row["setting"] for row in pending} == target_ids
            assert all(row["active"] == "no" for row in pending)
            assert before["data_version"]
            flags = ["--cluster=" + C, "--server=" + S]
            client.run(
                [
                    "service-setting-server",
                    "apply",
                    *flags,
                    "--data-version=" + before["data_version"],
                ]
            )
            started = time.monotonic()
            for seconds in (0, 3, 10, 30):
                time.sleep(max(0, started + seconds - time.monotonic()))
                observed = svc.snapshot("server", C, S)
                current = observed["settings"]
                assert len(current) == 2
                assert [{**row, "active": "no"} for row in current] == pending
                assert svc.snapshot("cluster", C)["settings"] == control
                for row in current:
                    response = client.run(
                        [
                            "service-setting-server",
                            "info",
                            *flags,
                            "--setting=" + row["setting"],
                        ]
                    )
                    raw, _ = parse_rows(response, "setting")
                    (detail,) = raw
                    assert (
                        detail["setting"] == row["setting"]
                        and detail["active"] == row["active"]
                    )
                print(
                    "Diagnostic only: server apply rc=0; list/info",
                    seconds,
                    "s, version changed:",
                    observed["data_version"] != before["data_version"],
                    "active:",
                    [row["active"] for row in current],
                    "cluster stable",
                    flush=True,
                )
            if any(row["active"] != "yes" for row in current):
                raise RuntimeError("Server activation not confirmed; no second apply")

    finally:
        for p in (ras, agent):
            p.terminate()
            p.wait(timeout=55)
        os.chdir("/")
