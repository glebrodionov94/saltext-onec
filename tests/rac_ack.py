#!/usr/bin/python3
"""Fault injection after a real RAC write in live_rac's private network only."""

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def _isolated():
    if (
        not __debug__
        or os.getuid() == 0
        or os.getenv("ONEC_DISPOSABLE") != "yes"
        or os.stat("/proc/self/ns/net").st_ino == int(os.environ["ONEC_HOST_NETNS"])
        or socket.if_nameindex() != [(1, "lo")]
    ):
        raise SystemExit("Private non-root lab required")


def _proxy():
    _isolated()
    root = Path(__file__).parent
    args = sys.argv[1:]
    if not args or args[-1] != "127.0.0.1:2545":
        raise SystemExit("Not a lab endpoint")
    command = args[:2]
    committed = root / "committed"
    mode = (root / "mode").read_text()
    if command == ["infobase", "create"]:
        with (root / "attempts").open("a") as log:
            print("create", file=log)
        if committed.exists():
            raise SystemExit("Unexpected second create")
    elif command not in (
        ["infobase", "summary"],
        ["infobase", "info"],
        ["cluster", "list"],
    ):
        (root / "unexpected").touch()
        raise SystemExit("Unexpected command")
    proc = subprocess.run(
        [str(Path(os.environ["ONEC_BIN"]) / "rac"), *args],
        capture_output=True,
        timeout=12,
    )
    if proc.returncode:
        raise SystemExit("Native RAC failed")
    if command == ["infobase", "create"]:
        committed.touch()
        if mode == "race":
            end = time.monotonic() + 75
            while not (root / "release").exists():
                if time.monotonic() >= end:
                    raise SystemExit("Barrier timeout")
                time.sleep(0.1)
            sys.stdout.buffer.write(proc.stdout)
            return
        if mode == "timeout":
            # Never forward the successful reply; let Salt kill this process.
            time.sleep(45)
        raise SystemExit(75)
    if command == ["infobase", "summary"] and committed.exists():
        if mode == "blind" or (mode == "transient" and not (root / "lost").exists()):
            (root / "lost").touch()
            raise SystemExit(75)
    sys.stdout.buffer.write(proc.stdout)


def _contend(proxy, apply, sc, cluster, auth):
    # Hold the first command between native commit and reply, not on a timer.
    with ThreadPoolExecutor(1) as pool:
        leader = pool.submit(apply, False)
        try:
            end = time.monotonic() + 35
            while not (proxy / "committed").exists():
                if leader.done():
                    leader.result()
                    raise AssertionError("Writer exited before barrier")
                assert time.monotonic() < end, "Commit barrier timeout"
                time.sleep(0.1)
            assert sc("onec_health.writer_status") == {
                "scope": "cachedir",
                "busy": True,
            }
            # Alternate configured profile; same private cachedir. The new
            # registration must not even be touched by a competing invocation.
            args = [
                "name=acktest",
                "profile=isolated",
                "cluster=" + cluster,
                "auth=" + auth,
                "scheduled_jobs_deny=False",
            ]
            snapshot = sc(
                "onec_infobase.info",
                "name=acktest",
                "profile=isolated",
                "cluster=" + cluster,
                "auth=" + auth,
            )
            assert snapshot["scheduled_jobs_deny"] == "on"
            sc("onec_infobase.update", *args, "test=False", expected_error="ONEC_BUSY")
            # state.single can be refused by Salt's own queue before module dispatch.
            # Permit concurrency only for this disposable competing SLS.
            competitor = {
                "acktest": {
                    "onec_infobase.managed": [
                        {"profile": "isolated"},
                        {"cluster": cluster},
                        {"auth": auth},
                        {"scheduled_jobs_deny": False},
                    ]
                }
            }
            (proxy.parent / "sls/compete.sls").write_text(json.dumps(competitor))
            sc(
                "state.apply",
                "compete",
                "concurrent=True",
                "test=False",
                expected_error="ONEC_BUSY",
            )
            dry = sc("onec_infobase.update", *args, "test=True")
            assert dry == {"scheduled_jobs_deny": {"old": "on", "new": "off"}}
            assert (
                sc(
                    "onec_infobase.info",
                    "name=acktest",
                    "profile=isolated",
                    "cluster=" + cluster,
                    "auth=" + auth,
                )
                == snapshot
            )
            assert not leader.done()
        finally:
            (proxy / "release").touch()
        result = leader.result(timeout=30)
        assert sc("onec_health.writer_status") == {"scope": "cachedir", "busy": False}
        print(
            "Concurrent execution and state rejected, read and plan successful",
            flush=True,
        )
        return result


def _version_check(sc, cluster, uid, auth):
    flags = [
        "profile=isolated",
        "cluster=" + cluster,
        "infobase=" + uid,
        "auth=" + auth,
    ]
    before = sc("onec_infobase.info", *flags)
    token = "expected_data_version=" + before["data_version"]
    args = ["state.single", "onec_infobase.managed", *flags, "name=acktest", token]
    for test, changed in [(True, True), (False, True), (False, False)]:
        ret = next(iter(sc(*args, "descr=approved", "test=" + str(test)).values()))
        assert (
            ret["result"] is (None if test else True)
            and bool(ret["changes"]) == changed
        )
        if test:
            assert sc("onec_infobase.info", *flags) == before
    after = sc("onec_infobase.info", *flags)
    assert (
        after["descr"] == "approved" and after["data_version"] != before["data_version"]
    )
    for test in (True, False):
        sc(
            *args,
            "descr=stale",
            "test=" + str(test),
            expected_error="RAC_VERSION_CONFLICT",
        )
    assert sc("onec_infobase.info", *flags) == after
    print("Versioned apply, repeat and two stale refusals verified", flush=True)


def exercise(work, cfg, sc, onec_infobase, cluster, auth, pgdir):
    _isolated()
    assert not onec_infobase.list_(cluster, auth=auth)

    def pgstate():
        query = "SELECT oid FROM pg_database WHERE datname='acktest'"
        return subprocess.check_output(
            [
                "psql",
                "-X",
                "-v",
                "ON_ERROR_STOP=1",
                "-h",
                str(pgdir),
                "-U",
                "qa",
                "-d",
                "postgres",
                "-Atc",
                query,
            ],
            text=True,
            timeout=10,
        ).strip()

    oid = pgstate()
    assert not oid
    for mode in ("timeout", "transient", "blind", "race"):
        proxy = work / mode
        proxy.mkdir(mode=0o700)
        shutil.copyfile(__file__, proxy / "rac")
        (proxy / "rac").chmod(0o700)
        (proxy / "mode").write_text(mode)
        cfg["onec"]["profiles"]["fault"] = {
            "bin_dir": str(proxy),
            "ras": "127.0.0.1:2545",
            "timeout": 95 if mode == "race" else 16,
        }
        (work / "conf/minion").write_text(json.dumps(cfg))
        kwargs = {
            "profile": "fault",
            "auth": auth,
            "db_server": "127.0.0.1",
            "db_name": "acktest",
            "db_credential": "pg",
            "create_database": mode == "timeout",
            "verify_delays": [1, 2],
            "scheduled_jobs_deny": True,
        }
        (work / "sls/ack.sls").write_text(
            json.dumps(
                {
                    "acktest": {
                        "onec_infobase.present": [{k: v} for k, v in kwargs.items()]
                    }
                }
            )
        )

        def apply(test, expected=None):
            data = sc(
                "state.apply", "ack", "test=" + str(test), expected_error=expected
            )
            assert len(data) == 1 and not (proxy / "unexpected").exists()
            return next(iter(data.values()))

        plan = apply(True)
        assert plan["result"] is None and plan["changes"]
        assert (
            not (proxy / "attempts").exists()
            and not onec_infobase.list_(cluster, auth=auth)
            and pgstate() == oid
        )
        if mode == "race":
            first = _contend(proxy, apply, sc, cluster, auth)
        else:
            first = apply(False, "RAC_UNCONFIRMED" if mode == "blind" else None)
        assert (proxy / "committed").exists()
        if mode in ("blind", "transient"):
            assert (proxy / "lost").exists()
        (row,) = onec_infobase.list_(cluster, auth=auth)
        uid = row["infobase"]
        detail = onec_infobase.info(cluster, infobase=uid, auth=auth)
        assert (
            detail["data_version"]
            and detail["name"] == detail["db_name"] == "acktest"
            and detail["scheduled_jobs_deny"] == "on"
        )
        if mode == "timeout":
            oid = pgstate()
        assert oid and pgstate() == oid
        if mode == "blind":
            assert first["result"] is False and not first["changes"]
            # External inspection succeeded above. Restore only the read path.
            (proxy / "mode").write_text("healthy")
        elif mode == "race":
            assert first["result"] is True and first["changes"]["infobase"] == uid
            assert not first["changes"].get("reconciled_after_error")
        else:
            code = "RAC_TIMEOUT" if mode == "timeout" else "RAC_FAILED"
            assert first["result"] is True and first["changes"]["infobase"] == uid
            assert (
                first["changes"]["reconciled_after_error"]
                and first["changes"]["write_error"] == code
            )
        repeat = apply(False)
        assert repeat["result"] is True and repeat["changes"] == {}
        assert (
            onec_infobase.info(cluster, infobase=uid, auth=auth) == detail
            and pgstate() == oid
        )
        assert (proxy / "attempts").read_text().splitlines() == ["create"]
        if mode == "race":
            _version_check(sc, cluster, uid, auth)
        assert onec_infobase.unregister("acktest", cluster, uid, auth=auth, test=False)
        assert not onec_infobase.list_(cluster, auth=auth) and pgstate() == oid
        print(
            "ACK",
            mode,
            first["result"],
            "one create, stable UUID and SQL OID, repeat clean",
            flush=True,
        )


if __name__ == "__main__":
    _proxy()
