import unittest
from unittest.mock import patch

import pytest

from saltext.onec.clients.rac import RacClient
from saltext.onec.modules import (
    onec_admin,
    onec_cluster,
    onec_infobase,
    onec_rule,
    onec_server,
    onec_session,
)
from saltext.onec.states import onec_admin as admin_state
from saltext.onec.states import onec_infobase as infobase_state
from saltext.onec.utils.transport import CommandError

pytestmark = pytest.mark.usefixtures("private_minion")

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"


class RacTest(unittest.TestCase):
    @pytest.fixture(autouse=True)
    def pillar_credentials(self, monkeypatch):
        self.credentials = {}
        for module in (onec_admin, onec_cluster, onec_infobase, onec_server):
            monkeypatch.setattr(
                module, "__pillar__", {"onec": {"credentials": self.credentials}}
            )

    def test_servers(self):
        data = f'server : {S}\nname : "Сервер: 01"\nport-range : 1560:1591\nsecret : hidden\n'
        with patch.object(RacClient, "run", return_value=data):
            self.assertEqual(
                onec_server.list_(C),
                [{"server": S, "name": "Сервер: 01", "port_range": "1560:1591"}],
            )
        for invalid in [data + "\n" + data, "failure", "name : wrong", "server : x"]:
            with (
                patch.object(RacClient, "run", return_value=invalid),
                self.assertRaises(ValueError),
            ):
                onec_server.list_(C)

    def test_sessions(self):
        data = f"infobase : {C}\nsession : {S}\nsession-id : 001\napp-id : 1CV8C\n"
        with patch.object(RacClient, "run", side_effect=[data, data, "", ""]) as run:
            self.assertTrue(onec_session.terminate(C, S, confirm=S))
            self.assertEqual(
                run.call_args_list[2].args[0][:2], ["session", "terminate"]
            )
        with patch.object(RacClient, "run") as run, self.assertRaises(ValueError):
            onec_session.terminate(C, S)
        run.assert_not_called()

    def test_transport(self):
        for bad in [True, -1, 0, float("nan"), float("inf")]:
            onec_server.__opts__["onec"] = {"timeout": bad}
            with self.assertRaisesRegex(ValueError, "PROFILE_INVALID: timeout"):
                onec_server.list_(C)

    def test_bootstrap(self):
        self.credentials["root"] = {"user": "first", "password": "protected"}
        for cluster, scope in [(None, "agent"), (C, "cluster")]:
            with patch.object(
                RacClient,
                "run",
                side_effect=[
                    "data-version : abc",
                    "",
                    "name : first\nauth : pwd\nread-only : no\n\ndata-version : def",
                ],
            ) as call:
                result = onec_admin.ensure(
                    "first",
                    scope=scope,
                    credential="root",
                    cluster=cluster,
                    bootstrap=True,
                    auth="root",
                    test=False,
                )
                self.assertNotIn("protected", str(result))
                self.assertNotIn(
                    "--" + scope + "-user=first", call.call_args_list[1].args[0]
                )
                self.assertIn(
                    "--" + scope + "-user=first", call.call_args_list[2].args[0]
                )
        with (
            patch.object(RacClient, "run", side_effect=CommandError("denied")) as call,
            self.assertRaises(RuntimeError),
        ):
            onec_admin.ensure(
                "first", scope="agent", credential="root", auth="root", test=False
            )
        self.assertEqual(call.call_count, 1)

    def test_never_remove_last_admin(self):
        with (
            patch.object(
                RacClient,
                "run",
                return_value="name : first\nread-only : no\n\ndata-version : abc",
            ) as call,
            self.assertRaises(ValueError),
        ):
            onec_admin.remove("first", scope="agent", test=False)
        self.assertEqual(call.call_count, 1)

    def test_state(self):
        self.credentials["root"] = {"user": "first", "password": "protected"}
        with (
            patch.dict(admin_state.__opts__, {"test": True}),
            patch.object(
                admin_state, "__salt__", {"onec_admin.ensure": onec_admin.ensure}
            ),
            patch.object(RacClient, "run", return_value="data-version : abc") as run,
        ):
            result = admin_state.present(
                "first", scope="agent", credential="root", bootstrap=True
            )
        self.assertIsNone(result["result"])
        self.assertEqual(result["changes"], {"added": "first", "scope": "agent"})
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][:3], ["agent", "admin", "list"])

    def test_create_uncertain(self):
        summary = f"infobase : {S}\nname : demo"
        info = (
            summary
            + "\ndb-name : pgdemo\ndbms : PostgreSQL\ndb-server : localhost\nscheduled-jobs-deny : on\ndata-version : abc"
        )
        for create in (True, False):
            with patch.object(
                RacClient,
                "run",
                side_effect=["", CommandError("timeout"), summary, info],
            ) as run:
                changes = onec_infobase.ensure(
                    "demo",
                    C,
                    "localhost",
                    "pgdemo",
                    create_database=create,
                    scheduled_jobs_deny=True,
                    test=False,
                )
                self.assertIn("created", changes)
                self.assertEqual(
                    "--create-database" in run.call_args_list[1].args[0], create
                )
                self.assertEqual(run.call_count, 4)
        with (
            patch.object(RacClient, "run", side_effect=[summary, info]) as run,
            self.assertRaises(ValueError),
        ):
            onec_infobase.ensure("demo", C, "localhost", "other", test=False)
        self.assertEqual(run.call_count, 2)

    def test_timeout_unconfirmed(self):
        with (
            patch.object(
                RacClient,
                "run",
                side_effect=["", CommandError("timeout"), "", "", ""],
            ) as run,
            patch("time.sleep"),
            self.assertRaises(RuntimeError),
        ):
            onec_infobase.ensure("demo", C, "localhost", "pgdemo", test=False)
        self.assertEqual(sum("create" in c.args[0] for c in run.call_args_list), 1)

    def test_unregister_never_drops_database(self):
        s = f"infobase : {S}\nname : demo"
        with patch.object(RacClient, "run", side_effect=[s, "", "", s, "", ""]) as run:
            onec_infobase.unregister("demo", C, S, test=False)
            (drop,) = [c.args[0] for c in run.call_args_list if "drop" in c.args[0]]
            self.assertNotIn("--drop-database", drop)
            self.assertNotIn("--clear-database", drop)

    def test_order_and_prune(self):
        x = {"rule_type": "always", "infobase_name": "x"}
        y = {"rule_type": "never", "infobase_name": "y"}
        z = {"rule_type": "auto"}
        extra = "abcdef01-1234-4321-8123-123456789ab1"
        data = (
            "".join(
                f"rule : {uid}\nobject-variant : connection\nservice : -1\n"
                f"infobase-name : {spec.get('infobase_name', '')}\napplication-ext : \n"
                f"rule-type : {spec['rule_type']}\npriority : 0\nactive : yes\n\n"
                for uid, spec in [(C, x), (S, y), (extra, z)]
            )
            + "data-version : abc"
        )
        with patch.object(RacClient, "run", return_value=data) as run:
            plan = onec_rule.reconcile(C, S, [y, x], prune=True)
            self.assertEqual(plan["operations"], [["move", 0, S], ["remove", 2, extra]])
            self.assertEqual(onec_rule.reconcile(C, S, [x, y, z]), {})
            with self.assertRaisesRegex(ValueError, "prune=True"):
                onec_rule.reconcile(C, S, [x])
            with self.assertRaisesRegex(ValueError, "Duplicate desired rules"):
                onec_rule.reconcile(C, S, [x, x], prune=True, test=False)
        self.assertEqual(run.call_count, 3)
        for call in run.call_args_list:
            self.assertEqual(call.args[0][:2], ["rule", "list"])

    def test_rule_conflict_stops(self):
        with (
            patch.object(
                RacClient,
                "run",
                side_effect=["data-version : abc", "", "data-version : def"],
            ) as run,
            self.assertRaises(RuntimeError),
        ):
            onec_rule.reconcile(
                C, S, [{"rule_type": "always"}, {"rule_type": "never"}], test=False
            )
        self.assertEqual(run.call_count, 3)
        self.assertIn("--data-version=abc", run.call_args_list[1].args[0])

    def test_move_preserves_priority(self):
        def line(uid, p):
            return f"rule : {uid}\nobject-variant : connection\nservice : -1\ninfobase-name : \napplication-ext : \nrule-type : always\npriority : {p}\nactive : yes\n\n"

        x, y, v = line(C, 0), line(S, 7), "data-version : abc"
        with patch.object(
            RacClient, "run", side_effect=[x + y + v, "", y + x + v]
        ) as run:
            onec_rule.reconcile(
                C,
                S,
                [{"rule_type": "always", "priority": 7}, {"rule_type": "always"}],
                test=False,
            )
            self.assertIn("--priority=7", run.call_args_list[1].args[0])

    def test_server_change(self):
        data = f"server : {S}\nconnections-limit : 12\ndata-version : abc"
        with patch.object(
            RacClient, "run", side_effect=[data, "", data.replace(" : 12", " : 20")]
        ) as run:
            onec_server.update(C, S, {"connections_limit": 20}, test=False)
            self.assertIn("--data-version=abc", run.call_args_list[1].args[0])
            self.assertIn("--connections-limit=20", run.call_args_list[1].args[0])
        for bad in [
            {"memory_limit": True},
            {"connections_limit": -1},
            {"server": C},
            {"port_range": "1600:1550"},
        ]:
            with patch.object(RacClient, "run") as run, self.assertRaises(ValueError):
                onec_server.update(C, S, bad)
            run.assert_not_called()

    def test_cluster_scope(self):
        self.credentials["boss"] = {"user": "boss", "password": "protected"}
        data = f"cluster : {C}\nname : old\ndata-version : abc"
        with patch.object(
            RacClient, "run", side_effect=[data, "", data.replace("old", "new")]
        ) as run:
            onec_cluster.update(C, {"name": "new"}, agent_auth="boss", test=False)
            self.assertIn("--agent-user=boss", run.call_args_list[1].args[0])
            self.assertNotIn("--cluster-user=boss", run.call_args_list[1].args[0])

    def test_credential_is_never_fetched_from_a_backend(self):
        from unittest.mock import Mock

        backend = Mock()
        self.credentials["boss"] = {
            "user": "boss",
            "password": "sdb://example/key",
        }
        with (
            patch.object(onec_server, "__salt__", {"sdb.get": backend}, create=True),
            patch.object(RacClient, "run") as rac,
            self.assertRaises(ValueError),
        ):
            onec_server.list_(C, auth="boss")
        backend.assert_not_called()
        rac.assert_not_called()

    def test_existing_ib_does_not_need_db_password(self):
        self.credentials["db"] = {"user": "owner"}
        entry = f"infobase : {S}\nname : demo"
        info = (
            entry
            + "\ndb-name : demo\ndbms : PostgreSQL\ndb-server : HOST\ndb-user : owner\ndata-version : abc"
        )
        with patch.object(RacClient, "run", side_effect=[entry, info]) as run:
            self.assertEqual(
                onec_infobase.ensure("demo", C, "host", "demo", "db", test=False),
                {},
            )
            self.assertEqual(run.call_count, 2)
        with (
            patch.object(RacClient, "run", return_value="") as run,
            self.assertRaises(ValueError),
        ):
            onec_infobase.ensure("demo", C, "host", "demo", "db", test=False)
        self.assertEqual(run.call_count, 1)

    def test_bad_output_and_timeout_redacted(self):
        import os
        import subprocess
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ("rac.exe" if os.name == "nt" else "rac")).touch()
            onec_server.__opts__["onec"] = {"bin_dir": d}
            for outcome in [
                subprocess.TimeoutExpired(["--cluster-pwd=hidden"], 1),
                (0, bytes([255]), b""),
            ]:
                with (
                    patch(
                        "saltext.onec.utils.transport._capture", side_effect=[outcome]
                    ),
                    self.assertRaises(RuntimeError) as err,
                ):
                    onec_server.list_(C)
                self.assertNotIn("hidden", str(err.exception))

    def test_refuse_admin_wrong_password_mode(self):
        self.credentials["boss"] = {"user": "boss", "password": "protected"}
        with (
            patch.object(
                RacClient,
                "run",
                return_value="name : boss\nauth : os\nread-only : yes\n\ndata-version : abc",
            ),
            self.assertRaises(ValueError),
        ):
            onec_admin.ensure(
                "boss", scope="agent", credential="boss", auth="boss", test=False
            )

    def test_partial_change_reporting(self):
        with (
            patch.dict(infobase_state.__opts__, {"test": False}),
            patch.object(
                infobase_state,
                "__salt__",
                {"onec_infobase.ensure": onec_infobase.ensure},
            ),
            patch.object(
                RacClient, "run", side_effect=["", CommandError("lost"), ""]
            ) as run,
        ):
            result = infobase_state.present(
                "lab", "localhost", "lab", cluster=C, verify_delays=[]
            )
        self.assertFalse(result["result"])
        self.assertIn("physical DB", result["comment"])
        self.assertIn("RAC_UNCONFIRMED", result["comment"])
        self.assertEqual(run.call_count, 3)

    def test_unregistration_after_lost_reply(self):
        listing = f"infobase : {S}\nname : demo"
        with patch.object(
            RacClient,
            "run",
            side_effect=[listing, "", "", listing, CommandError("lost"), ""],
        ) as run:
            self.assertTrue(
                onec_infobase.unregister("demo", C, S, test=False)[
                    "reconciled_after_error"
                ]
            )
            self.assertEqual(sum("drop" in c.args[0] for c in run.call_args_list), 1)
        for last in [listing, listing.replace(S, C), CommandError("read error")]:
            with (
                patch.object(
                    RacClient,
                    "run",
                    side_effect=[listing, "", "", listing, CommandError("lost"), last],
                ) as run,
                self.assertRaises(RuntimeError),
            ):
                onec_infobase.unregister("demo", C, S, test=False)
            self.assertEqual(run.call_count, 6)

    def test_reject_incomplete_registration_list(self):
        with (
            patch.object(RacClient, "run", return_value="data-version : abc") as run,
            self.assertRaises(ValueError),
        ):
            onec_infobase.ensure("lab", C, "localhost", "lab", test=False)
        self.assertEqual(run.call_count, 1)

    def test_admin_removal_after_lost_reply(self):
        self.credentials["boss"] = {"user": "boss", "password": "protected"}
        data = "name : boss\nauth : pwd\nread-only : no\n\nname : other\nread-only : no\n\ndata-version : abc"
        with patch.object(
            RacClient,
            "run",
            side_effect=[
                data,
                CommandError("lost"),
                "name : boss\nauth : pwd\nread-only : no\n\ndata-version : def",
            ],
        ) as run:
            self.assertTrue(
                onec_admin.remove(
                    "other", scope="cluster", cluster=C, auth="boss", test=False
                )["reconciled_after_error"]
            )
            self.assertEqual(run.call_count, 3)

    def test_session_closed_concurrently(self):
        row = f"session : {S}\ninfobase : {C}\nsession-id : 10\napp-id : 1CV8C"
        with patch.object(
            RacClient,
            "run",
            side_effect=[row, row, CommandError("lost"), ""],
        ) as run:
            # Concurrent exit confirms absence, not that terminate succeeded.
            with self.assertRaisesRegex(CommandError, "RAC_FAILED:") as failure:
                onec_session.terminate(C, S, confirm=S)
            self.assertNotIn("lost", str(failure.exception))
            self.assertEqual(
                [call.args[0][:2] for call in run.call_args_list],
                [
                    ["session", "list"],
                    ["session", "info"],
                    ["session", "terminate"],
                    ["session", "list"],
                ],
            )
        with patch.object(RacClient, "run", side_effect=[row, row, "", ""]) as run:
            self.assertTrue(onec_session.terminate(C, S, confirm=S))
            self.assertEqual(run.call_count, 4)
