"""Opt-in, read-only smoke check with an existing isolated Salt config and trusted tools."""

import argparse
import json
import re
import subprocess
from pathlib import Path
from uuid import UUID


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--salt-call", required=True, type=Path)
    parser.add_argument("--config-dir", required=True, type=Path)
    parser.add_argument("--cluster", required=True, type=UUID)
    parser.add_argument("--expected-name", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--auth-ref")
    parser.add_argument("--agent-auth-ref")
    args = parser.parse_args()
    if (
        not args.salt_call.is_absolute()
        or not args.salt_call.is_file()
        or args.salt_call.suffix.lower() in (".bat", ".cmd")
    ):
        parser.error("Provide the absolute path to the native salt-call executable")
    if not args.config_dir.is_absolute() or not (args.config_dir / "minion").is_file():
        parser.error("Provide a private config directory with a minion file")
    if not args.cluster.int or not args.expected_name:
        parser.error("Expected a nonzero UUID and exact name")
    for value in (args.profile, args.auth_ref, args.agent_auth_ref):
        if value is not None and not re.fullmatch("[a-zA-Z0-9_.-]+", value):
            parser.error("Expected a reference name, never a password")
    uid = str(args.cluster)
    base = [
        str(args.salt_call),
        "--local",
        "-c",
        str(args.config_dir),
        "--retcode-passthrough",
        "--out=json",
    ]
    profile = [] if args.profile is None else ["profile=" + args.profile]
    auth = [] if args.auth_ref is None else ["auth=" + args.auth_ref]
    agent = [] if args.agent_auth_ref is None else ["agent_auth=" + args.agent_auth_ref]

    def call(fn, *params):
        try:
            proc = subprocess.run(
                [*base, fn, *params, *profile],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=120,
            )
            if proc.returncode:
                raise SystemExit(f"{fn}: Salt returned {proc.returncode}")
            return json.loads(proc.stdout)["local"]
        except (ValueError, TypeError, KeyError, OSError, subprocess.TimeoutExpired):
            raise SystemExit(f"{fn}: invalid or missing Salt JSON response") from None

    def identify():
        rows = call("onec_cluster.list")
        if not isinstance(rows, list) or [
            r.get("name")
            for r in rows
            if isinstance(r, dict) and r.get("cluster") == uid
        ] != [args.expected_name]:
            raise SystemExit("Cluster name/UUID mismatch; check RAS and code page")

    identify()
    flags = ["cluster=" + uid, *auth]
    health = call("onec_health.check", *flags, *agent, "require_same_version=True")
    if (
        not isinstance(health, dict)
        or health.get("healthy") is not True
        or health.get("cluster") != uid
    ):
        raise SystemExit("Health check failed")
    print(
        "Exact cluster name and UUID verified; version",
        health["rac_version"],
        flush=True,
    )
    for mode in (
        "server",
        "infobase",
        "session",
        "manager",
        "process",
        "service",
        "connection",
        "lock",
        "license",
        "counter",
        "limit",
        "profile",
    ):
        fn = "onec_" + mode + ".list"
        data = call(fn, *flags)
        if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
            raise SystemExit(fn + ": unexpected inventory")
        print(fn, len(data), flush=True)
        if mode in ("manager", "process") and data:
            obj = str(UUID(data[0][mode]))
            detail = call("onec_" + mode + ".info", *flags, mode + "=" + obj)
            if not isinstance(detail, dict) or detail.get(mode) != obj:
                raise SystemExit(mode + ": runtime identity changed")
    identify()
    print("Read-only checks passed; no write, license entitlement or recovery tested")


if __name__ == "__main__":
    main()
