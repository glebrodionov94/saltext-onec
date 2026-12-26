"""Opt-in acceptance ONLY in a new disposable Linux PrivateNetwork systemd unit.
Requires a wheel on PYTHONPATH, ONEC_BIN, PostgreSQL tools on PATH and non-root UID.
Starts fresh servers under a private working directory. Never targets an existing cluster.
"""

import json
import os
import pathlib
import secrets
import socket
import subprocess
import tempfile
import time

from saltext.onec.modules import onec_rac as a

if not __debug__ or os.getuid() == 0 or os.environ.get("ONEC_DISPOSABLE") != "yes":
    raise SystemExit("Requires non-root disposable test unit and assertions")
if socket.if_nameindex() != [(1, "lo")] or os.stat("/proc/self/ns/net").st_ino == int(
    os.environ["ONEC_HOST_NETNS"]
):
    raise SystemExit("Private network required")
if pathlib.Path.cwd().stat().st_mode & 0o077 or list(pathlib.Path.cwd().iterdir()):
    raise SystemExit("Empty private working directory required")
os.umask(0o077)
root = pathlib.Path.cwd()
os.environ.update(HOME=str(root), TMPDIR=str(root))
bin_dir = pathlib.Path(os.environ["ONEC_BIN"]).resolve(strict=True)
creds = {
    k: {"user": k, "password": secrets.token_hex(18)}
    for k in ["agent1", "agent2", "cluster1", "cluster2", "qa"]
}
creds["pg"] = creds.pop("qa")
a.__pillar__ = {"onec": {"credentials": creds}}
a.__opts__ = {
    "cachedir": str(root),
    "onec": {"bin_dir": str(bin_dir), "ras": "127.0.0.1:2545"},
}
for port in [1540, 1541, 2545, 5432]:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", port))
pwfile = root / "init-password"
pwfile.write_text(creds["pg"]["password"] + "\n")
subprocess.run(
    [
        "initdb",
        "-D",
        "pg",
        "-U",
        "qa",
        "--locale=ru_RU.UTF-8",
        "--auth-local=trust",
        "--auth-host=scram-sha-256",
        "--pwfile=" + str(pwfile),
    ],
    check=True,
    stdout=subprocess.DEVNULL,
)
pwfile.unlink()
subprocess.run(
    [
        "pg_ctl",
        "-D",
        "pg",
        "-o",
        f"-h 127.0.0.1 -k {root} -p 5432 -c shared_buffers=16MB -c max_connections=30",
        "-l",
        str(root / "pg.log"),
        "start",
    ],
    check=True,
)
agent = subprocess.Popen(
    [
        str(bin_dir / "ragent"),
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
ras = subprocess.Popen(
    [str(bin_dir / "ras"), "cluster", "--port=2545", "localhost:1540"]
)
for retry in range(30):
    assert agent.poll() is None and ras.poll() is None
    try:
        clusters = a._rows(a._run(["cluster", "list"]), "cluster")[0]
        if len(clusters) == 1:
            C = clusters[0]["cluster"]
            servers = a.servers(C)
            if len(servers) == 1 and servers[0]["status"] == "active":
                S = servers[0]["server"]
                break
    except RuntimeError:
        pass
    time.sleep(1)
else:
    raise SystemExit("No isolated cluster")
assert not a.admins() and not a.admins(C) and not a.infobases(C) and not a.rules(C, S)
for scope, cluster in [("agent", None), ("cluster", C)]:
    user = scope + "1"
    for test, changed in [(True, True), (False, True), (False, False)]:
        assert (
            bool(
                a.admin_present(
                    user, user, cluster, auth=user, bootstrap=True, test=test
                )
            )
            == changed
        )
    assert a.admins(cluster, user)[0]["name"] == user
print("bootstrap OK", flush=True)
h = "cluster1"


def shutdown():
    # Keep each dependency up until its caller has finished shutting down.
    for service in (ras, agent):
        start = time.monotonic()
        service.terminate()
        rc = service.wait(timeout=60)
        print(
            pathlib.Path(service.args[0]).name,
            "shutdown",
            rc,
            round(time.monotonic() - start, 2),
            flush=True,
        )
        assert rc in (0, -15)
    subprocess.run(["pg_ctl", "-D", "pg", "stop", "-m", "fast"], check=True)


def snapshot():
    return [
        a.admins(None, "agent1"),
        a.admins(C, h),
        a.servers(C, h),
        a.rules(C, S, h),
        *[
            a._run(
                [
                    mode,
                    "list",
                    "--cluster=" + C,
                    *a._Legacy(a.__opts__, a.__pillar__).auth(h),
                ]
            )
            for mode in ("counter", "limit", "profile")
        ],
        a._run(["cluster", "list"]),
        [a.infobase_info(C, x["infobase"], h) for x in a.infobases(C, h)],
    ]


with tempfile.TemporaryDirectory(dir=root) as td:
    r = pathlib.Path(td)
    for sub in ("conf", "sls", "pillar"):
        (r / sub).mkdir()
    cfg = {
        "id": "onec-real-lab",
        "file_client": "local",
        "minion_id_caching": False,
        "file_roots": {"base": [str(r / "sls")]},
        "pillar_roots": {"base": [str(r / "pillar")]},
        "onec": {
            "profiles": {
                "isolated": a.__opts__["onec"],
                "offline": {"bin_dir": str(bin_dir), "ras": "127.0.0.1:1"},
            }
        },
    }
    for key in [
        "cachedir",
        "pki_dir",
        "sock_dir",
        "log_file",
        "pidfile",
        "extension_modules",
    ]:
        cfg[key] = str(r / key)
    (r / "conf/minion").write_text(json.dumps(cfg))
    (r / "pillar/top.sls").write_text("base:\n  'onec-real-lab':\n    - credentials\n")
    (r / "pillar/credentials.sls").write_text(json.dumps(a.__pillar__))

    def sc(*args, expected_error=None):
        p = subprocess.run(
            [
                "salt-call",
                "--local",
                "-c",
                str(r / "conf"),
                "--retcode-passthrough",
                "--out=json",
                *args,
            ],
            check=False,
            capture_output=True,
            timeout=120,
        )
        assert all(
            v["password"].encode() not in p.stdout + p.stderr for v in creds.values()
        )
        if expected_error is not None:
            assert p.returncode and b"Traceback" not in p.stderr + p.stdout
            if not args[0].startswith("state."):
                assert expected_error.encode() in p.stderr + p.stdout
                print("safe execution refusal:", expected_error, flush=True)
                return None
        data = json.loads(p.stdout)["local"]
        if expected_error is not None:
            assert isinstance(data, dict)
            item = next(iter(data.values()))
            assert (
                item["result"] is False
                and not item["changes"]
                and expected_error in item["comment"]
            ), item["comment"]
            print("safe refusal:", expected_error, flush=True)
            return data
        if p.returncode:
            print(
                "failed",
                args,
                [(k, v.get("comment")) for k, v in data.items()]
                if isinstance(data, dict)
                else str(data)[:300],
            )
            raise RuntimeError("Salt returned error")
        return data

    if os.getenv("ONEC_ACK_TEST") == "yes":
        from rac_ack import exercise

        exercise(r, cfg, sc, a, C, h, root)
        shutdown()
        raise SystemExit(0)

    for flag, reason in [
        ([], "PROFILE_AMBIGUOUS"),
        (["profile=absent"], "PROFILE_UNKNOWN"),
        (["profile=offline"], "RAS_UNAVAILABLE"),
    ]:
        sc(
            "state.single",
            "onec_rac.cluster_managed",
            "name=probe",
            'settings={"name":"NO"}',
            "test=True",
            *flag,
            expected_error=reason,
        )
    assert sc("onec.clusters", "profile=isolated")[0]["cluster"] == C

    declared = sc("onec.capabilities", "mode=server", "profile=isolated")["commands"]
    assert (
        "cluster-port" in declared["insert"]
        and "cluster-port" not in declared["update"]
    )

    resources = os.environ.get("ONEC_RESOURCE_TEST") == "yes"

    if resources:
        sc(
            "state.single",
            "onec_admin.present",
            "profile=isolated",
            "name=unsafe",
            "scope=cluster",
            "os_user=localtest",
            "auth=cluster1",
            "read_only=True",
            "test=False",
            expected_error="READ_ONLY_UNVERIFIED",
        )
        assert len(a.admins(C, h)) == 1

    def state(fn, **kw):
        kw["profile"] = "isolated"
        if not resources:
            return {"onec_rac." + fn: [{k: v} for k, v in kw.items()]}
        public = {
            "admin_present": "onec_admin.present",
            "admin_absent": "onec_admin.absent",
            "infobase_present": "onec_infobase.present",
            "infobase_absent": "onec_infobase.absent",
            "server_managed": "onec_server.managed",
            "cluster_managed": "onec_cluster.managed",
            "rules_managed": "onec_rule.managed",
        }[fn]
        if fn.startswith("admin_"):
            kw.setdefault("scope", "agent")
            if fn == "admin_present":
                kw["read_only"] = kw["scope"] == "agent"
        if "settings" in kw:
            kw["settings"] = {k.replace("-", "_"): v for k, v in kw["settings"].items()}
        if fn == "rules_managed":
            kw["rules"] = [
                {k.replace("-", "_"): v for k, v in row.items()}
                for row in kw.pop("desired")
            ]
        if fn == "infobase_present" and not kw.get("create_database"):
            public = "onec_infobase.managed"
            for k in ("db_name", "db_server", "db_credential", "create_database"):
                kw.pop(k)
        return {public: [{k: v} for k, v in kw.items()]}

    if resources:
        sc(
            "state.single",
            "onec_infobase.managed",
            "profile=isolated",
            "name=NeverCreate",
            "auth=cluster1",
            "scheduled_jobs_deny=True",
            "test=False",
            expected_error="RAC_NOT_FOUND",
        )
        assert not a.infobases(C, h)
        assert sc("onec_cluster.list", "profile=isolated")[0]["cluster"] == C
        assert (
            sc(
                "onec_server.info",
                "cluster=" + C,
                "server=" + S,
                "auth=cluster1",
                "profile=isolated",
            )["server"]
            == S
        )

    sls = {
        "agent2": state("admin_present", credential="agent2", auth="agent1"),
        "cluster2": state(
            "admin_present", scope="cluster", credential="cluster2", auth=h
        ),
        "srv": state(
            "server_managed",
            agent_host=servers[0]["agent-host"].upper(),
            agent_port=int(servers[0]["agent-port"]),
            auth=h,
            settings={"connections-limit": 252},
        ),
        "cl": state(
            "cluster_managed",
            agent_auth="agent1",
            settings={"name": "Salt QA"},
        ),
        "ibtest": state(
            "infobase_present",
            auth=h,
            db_server="127.0.0.1",
            db_name="ibtest",
            db_credential="pg",
            scheduled_jobs_deny=True,
            create_database=True,
            license_distribution=False,
        ),
        "rules": state(
            "rules_managed",
            agent_host=servers[0]["agent-host"],
            agent_port=int(servers[0]["agent-port"]),
            auth=h,
            prune=True,
            desired=[
                {"rule-type": "always", "priority": 1, "infobase-name": "qa1"},
                {"rule-type": "auto"},
            ],
        ),
    }

    def run(sls):
        (r / "sls/check.sls").write_text(json.dumps(sls, ensure_ascii=False))
        assert set(sc("state.show_sls", "check")) == set(sls)
        before = snapshot()
        after = None
        for test in (True, False, False):
            data = sc("state.apply", "check", "test=" + str(test))
            assert {v["__id__"] for v in data.values()} == set(sls)
            for rec in data.values():
                if rec["__id__"] in ("srv", "rules"):
                    assert S in rec["comment"]
                if rec["__id__"] != "agent2":
                    assert C in rec["comment"], rec["__id__"]
            print(
                "test=",
                test,
                [(v["__id__"], v["result"], bool(v["changes"])) for v in data.values()],
                flush=True,
            )
            assert all(
                v["result"] is (None if test and v["changes"] else True)
                for v in data.values()
            )
            if test:
                assert before == snapshot() and all(v["changes"] for v in data.values())
            elif after is not None:
                assert (
                    not any(v["changes"] for v in data.values()) and after == snapshot()
                )
            else:
                assert all(v["changes"] for v in data.values())
                after = snapshot()

    run(sls)
    if resources:
        ib_id = a.infobases(C, h)[0]["infobase"]
        # No destructive action: validate live records from the newly created IB.
        for fn, key, expected in [
            ("onec_session.list", "app_id", "RAS"),
            ("onec_connection.list", "application", "JobScheduler"),
        ]:
            activity = sc(
                fn, "cluster=" + C, "auth=" + h, "profile=isolated", "infobase=" + ib_id
            )
            assert all(row["infobase"] == ib_id for row in activity)
            print(
                "runtime",
                fn,
                len(activity),
                expected,
                "observed",
                any(row.get(key) == expected for row in activity),
                flush=True,
            )
        for fn, extra in [
            ("onec_storage.list", ["infobase=" + ib_id]),
            ("onec_service.server_settings", ["server=" + S]),
            ("onec_service.cluster_settings", []),
        ]:
            info = sc(fn, "cluster=" + C, "auth=" + h, "profile=isolated", *extra)
            assert isinstance(info, list)
            print("inventory", fn, len(info), flush=True)

        def policy(fn, **kw):
            return {
                fn: [
                    {"profile": "isolated"},
                    {"auth": h},
                    *[{k: v} for k, v in kw.items()],
                ]
            }

        def inventory(mode):
            return sc(
                "onec_" + mode + ".list",
                "profile=isolated",
                "cluster=" + C,
                "auth=" + h,
            )

        counter = {
            "collection_time": 60,
            "group": "users",
            "filter_type": "all",
            "duration": True,
        }
        limit = {"counter": "monitor", "action": "none", "duration": 120}
        flags = ["--cluster=" + C, *a._Legacy(a.__opts__, a.__pillar__).auth(h)]
        a._run(
            [
                "profile",
                "update",
                "--name=restricted",
                "--config=yes",
                "--priv=no",
                *flags,
            ]
        )
        assert inventory("profile")[0]["config"] == "yes"
        run(
            {
                "monitor": policy("onec_counter.present", settings=counter),
                "restricted": policy(
                    "onec_profile.managed", settings={"config": False}
                ),
            }
        )
        assert inventory("profile")[0]["config"] == "no"
        assert inventory("counter")[0]["duration"] == "analyze"
        run({"monitor": policy("onec_counter.managed", settings={"cpu_time": True})})
        assert inventory("counter")[0]["cpu_time"] == "analyze"
        assert inventory("counter")[0]["duration"] == "analyze"
        run({"observe": policy("onec_limit.present", settings=limit)})
        assert inventory("limit")[0]["duration"] == "120"
        sc(
            "state.single",
            "onec_counter.absent",
            "name=monitor",
            "confirm=monitor",
            "auth=" + h,
            "profile=isolated",
            "test=False",
            expected_error="COUNTER_BOUND",
        )
        run({"observe": policy("onec_limit.managed", settings={"duration": 130})})
        assert inventory("limit")[0]["duration"] == "130"
        run({"observe": policy("onec_limit.absent", confirm="observe")})
        run({"monitor": policy("onec_counter.absent", confirm="monitor")})
        assert not inventory("counter") and not inventory("limit")
        print(
            "Profile restriction, counters, passive limits and dependency guard OK",
            flush=True,
        )
    if resources:
        for scope, uid in [("agent", None), ("cluster", C)]:
            created = next(
                row for row in a.admins(uid, scope + "1") if row["name"] == scope + "2"
            )
            assert created["read-only"] == ("yes" if uid is None else "no")
        print("Agent reader and cluster writer verified", flush=True)
    ib = next(i for i in a.infobases(C, h) if i["name"] == "ibtest")
    assert a.infobase_info(C, ib["infobase"], h)["license-distribution"] == "deny"
    run(
        {
            "ibtest": state(
                "infobase_present",
                auth=h,
                db_server="127.0.0.1",
                db_name="ibtest",
                db_credential="pg",
                create_database=False,
                license_distribution=True,
            )
        }
    )
    properties = a.infobase_info(C, ib["infobase"], h)
    assert properties["license-distribution"] == "allow"
    assert properties["scheduled-jobs-deny"] == "on"
    print("Independent license setting and unchanged IB UUID verified", flush=True)
    run(
        {
            "ibtest": state("infobase_absent", infobase=ib["infobase"], auth=h),
            "cluster2": state("admin_absent", scope="cluster", auth=h),
            "agent2": state("admin_absent", auth="agent1"),
        }
    )
    subprocess.run(
        [
            "psql",
            "-h",
            str(root),
            "-U",
            "qa",
            "ibtest",
            "-Atc",
            "select current_database()",
        ],
        check=True,
    )

assert a.apply_rules(C, C, auth=h)["submitted"] == "partial"
assert all(row["active"] == "yes" for row in a.rules(C, S, h))
assert a.rules_managed(
    C,
    S,
    [
        {"rule-type": "auto"},
        {"rule-type": "always", "priority": 1, "infobase-name": "qa1"},
    ],
    auth=h,
    test=False,
)
assert a.rules_managed(
    C,
    S,
    [{"rule-type": "always", "priority": 1, "infobase-name": "qa1"}],
    prune=True,
    auth=h,
    test=False,
)
assert a.rules(C, S, h)[0]["priority"] == "1"
assert not a.rules_managed(
    C,
    S,
    [{"rule-type": "always", "priority": 1, "infobase-name": "qa1"}],
    auth=h,
    test=False,
)
assert a.infobase_present(
    "restored", C, "127.0.0.1", "ibtest", "pg", False, auth=h, test=False
)
assert not a.infobase_present(
    "restored", C, "127.0.0.1", "ibtest", "pg", False, auth=h, test=False
)
assert agent.poll() is None and ras.poll() is None
print("Ordered rules and registration of existing DB OK", flush=True)
shutdown()
