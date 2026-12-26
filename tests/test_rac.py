import unittest
from unittest.mock import patch

import pytest

pytestmark = pytest.mark.usefixtures("private_minion")

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"


class RacTest(unittest.TestCase):
    def setUp(self):
        from saltext.onec.modules import onec_rac

        self.api = onec_rac
        self.api.__opts__["onec"] = {}
        self.api.__pillar__ = {}
        self.api.__salt__ = {}

    def test_servers(self):
        data = f'server : {S}\nname : "Сервер: 01"\nport-range : 1560:1591\nsecret : hidden\n'
        with patch.object(self.api, "_run", return_value=data):
            self.assertEqual(
                self.api.servers(C),
                [{"server": S, "name": "Сервер: 01", "port-range": "1560:1591"}],
            )
        for invalid in [data + "\n" + data, "failure", "name : wrong", "server : x"]:
            with (
                patch.object(self.api, "_run", return_value=invalid),
                self.assertRaises(ValueError),
            ):
                self.api.servers(C)

    def test_sessions(self):
        data = f"infobase : {C}\nsession : {S}\nsession-id : 001\napp-id : 1CV8C\n"
        with patch.object(self.api, "_run", side_effect=[data, data, "", ""]) as run:
            self.assertTrue(self.api.terminate_session(C, S, confirm=S))
            self.assertEqual(
                run.call_args_list[2].args[0][:2], ["session", "terminate"]
            )
        with self.assertRaises(ValueError):
            self.api.terminate_session(C, S)

    def test_transport(self):
        for bad in [True, -1, 0, float("nan"), float("inf")]:
            self.api.__opts__["onec"]["timeout"] = bad
            with self.assertRaises(ValueError):
                self.api.servers(C)

    def test_bootstrap(self):
        a = self.api
        a.__pillar__ = {
            "onec": {
                "credentials": {"root": {"user": "first", "password": "protected"}}
            }
        }
        for cluster, scope in [(None, "agent"), (C, "cluster")]:
            with patch.object(
                a,
                "_run",
                side_effect=[
                    "data-version : abc",
                    "",
                    "name : first\nauth : pwd\nread-only : no\n\ndata-version : def",
                ],
            ) as call:
                result = a.admin_present(
                    "first",
                    "root",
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
            patch.object(a, "_run", side_effect=a._Failed("denied")) as call,
            self.assertRaises(RuntimeError),
        ):
            a.admin_present("first", "root", auth="root", test=False)
        self.assertEqual(call.call_count, 1)

    def test_never_remove_last_admin(self):
        with (
            patch.object(
                self.api,
                "_run",
                return_value="name : first\nread-only : no\n\ndata-version : abc",
            ) as call,
            self.assertRaises(ValueError),
        ):
            self.api.admin_absent("first", test=False)
        self.assertEqual(call.call_count, 1)

    def test_state(self):
        from saltext.onec.states import onec_rac as state

        state.__opts__ = {"test": True}
        state.__salt__ = {
            "onec_rac.admin_present": lambda **kw: (
                {"add": "first"} if kw["test"] else {}
            )
        }
        self.assertIsNone(
            state.admin_present("first", "root", bootstrap=True)["result"]
        )

    def test_create_uncertain(self):
        a = self.api
        summary = f"infobase : {S}\nname : demo"
        info = (
            summary
            + "\ndb-name : pgdemo\ndbms : PostgreSQL\ndb-server : localhost\nscheduled-jobs-deny : on\ndata-version : abc"
        )
        for create in (True, False):
            with patch.object(
                a, "_run", side_effect=["", a._Failed("timeout"), summary, info]
            ) as run:
                changes = a.infobase_present(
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
            patch.object(a, "_run", side_effect=[summary, info]) as run,
            self.assertRaises(ValueError),
        ):
            a.infobase_present("demo", C, "localhost", "other", test=False)
        self.assertEqual(run.call_count, 2)

    def test_timeout_unconfirmed(self):
        with (
            patch.object(
                self.api,
                "_run",
                side_effect=["", self.api._Failed("timeout"), "", "", ""],
            ) as run,
            patch("time.sleep"),
            self.assertRaises(RuntimeError),
        ):
            self.api.infobase_present("demo", C, "localhost", "pgdemo", test=False)
        self.assertEqual(sum("create" in c.args[0] for c in run.call_args_list), 1)

    def test_unregister_never_drops_database(self):
        s = f"infobase : {S}\nname : demo"
        with patch.object(self.api, "_run", side_effect=[s, "", "", s, "", ""]) as run:
            self.api.infobase_absent("demo", C, S, test=False)
            (drop,) = [c.args[0] for c in run.call_args_list if "drop" in c.args[0]]
            self.assertNotIn("--drop-database", drop)
            self.assertNotIn("--clear-database", drop)

    def test_order_and_prune(self):
        a = self.api
        x = a._rule({"rule-type": "always", "infobase-name": "x"})
        y = a._rule({"rule-type": "never", "infobase-name": "y"})
        z = a._rule({"rule-type": "auto"})
        rows = [
            dict(x, rule=C),
            dict(y, rule=S),
            dict(z, rule="abcdef01-1234-4321-8123-123456789ab1"),
        ]
        steps = a._plan(rows, [y, x], True)
        self.assertEqual(
            [(i[0], i[2]) for i in steps], [("move", S), ("remove", rows[-1]["rule"])]
        )
        self.assertEqual(a._plan(rows, [x, y, z], False), [])
        with self.assertRaises(ValueError):
            a._plan(rows, [x], False)
        with self.assertRaises(ValueError):
            a.rules_managed(C, S, [x, x], prune=True, test=False)

    def test_rule_conflict_stops(self):
        a = self.api
        with (
            patch.object(
                a, "_run", side_effect=["data-version : abc", "", "data-version : def"]
            ) as run,
            self.assertRaises(RuntimeError),
        ):
            a.rules_managed(
                C, S, [{"rule-type": "always"}, {"rule-type": "never"}], test=False
            )
        self.assertEqual(run.call_count, 3)
        self.assertIn("--data-version=abc", run.call_args_list[1].args[0])

    def test_move_preserves_priority(self):
        def line(uid, p):
            return f"rule : {uid}\nobject-variant : connection\nservice : -1\ninfobase-name : \napplication-ext : \nrule-type : always\npriority : {p}\nactive : yes\n\n"

        x, y, v = line(C, 0), line(S, 7), "data-version : abc"
        with patch.object(
            self.api, "_run", side_effect=[x + y + v, "", y + x + v]
        ) as run:
            self.api.rules_managed(
                C,
                S,
                [{"rule-type": "always", "priority": 7}, {"rule-type": "always"}],
                test=False,
            )
            self.assertIn("--priority=7", run.call_args_list[1].args[0])

    def test_server_change(self):
        data = f"server : {S}\nconnections-limit : 12\ndata-version : abc"
        with patch.object(
            self.api, "_run", side_effect=[data, "", data.replace(" : 12", " : 20")]
        ) as run:
            self.api.server_managed(C, S, {"connections-limit": 20}, test=False)
            self.assertIn("--data-version=abc", run.call_args_list[1].args[0])
            self.assertIn("--connections-limit=20", run.call_args_list[1].args[0])
        for bad in [
            {"memory-limit": True},
            {"connections-limit": -1},
            {"server": C},
            {"port-range": "1600:1550"},
        ]:
            with self.assertRaises(ValueError):
                self.api.server_managed(C, S, bad)

    def test_cluster_scope(self):
        self.api.__pillar__ = {
            "onec": {"credentials": {"boss": {"user": "boss", "password": "protected"}}}
        }
        data = f"cluster : {C}\nname : old\ndata-version : abc"
        with patch.object(
            self.api, "_run", side_effect=[data, "", data.replace("old", "new")]
        ) as run:
            self.api.cluster_managed(C, {"name": "new"}, agent_auth="boss", test=False)
            self.assertIn("--agent-user=boss", run.call_args_list[1].args[0])
            self.assertNotIn("--cluster-user=boss", run.call_args_list[1].args[0])

    def test_credential_is_never_fetched_from_a_backend(self):
        from unittest.mock import Mock

        backend = Mock()
        self.api.__salt__ = {"sdb.get": backend}
        self.api.__pillar__ = {
            "onec": {
                "credentials": {
                    "boss": {"user": "boss", "password": "sdb://example/key"}
                }
            }
        }
        with patch.object(self.api, "_run") as rac, self.assertRaises(ValueError):
            self.api.servers(C, auth="boss")
        backend.assert_not_called()
        rac.assert_not_called()

    def test_existing_ib_does_not_need_db_password(self):
        self.api.__pillar__ = {"onec": {"credentials": {"db": {"user": "owner"}}}}
        entry = f"infobase : {S}\nname : demo"
        info = (
            entry
            + "\ndb-name : demo\ndbms : PostgreSQL\ndb-server : HOST\ndb-user : owner\ndata-version : abc"
        )
        with patch.object(self.api, "_run", side_effect=[entry, info]) as run:
            self.assertEqual(
                self.api.infobase_present("demo", C, "host", "demo", "db", test=False),
                {},
            )
            self.assertEqual(run.call_count, 2)
        with (
            patch.object(self.api, "_run", return_value="") as run,
            self.assertRaises(ValueError),
        ):
            self.api.infobase_present("demo", C, "host", "demo", "db", test=False)
        self.assertEqual(run.call_count, 1)

    def test_bad_output_and_timeout_redacted(self):
        import os
        import subprocess
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as d:
            (Path(d) / ("rac.exe" if os.name == "nt" else "rac")).touch()
            self.api.__opts__ = {"onec": {"bin_dir": d}}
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
                    self.api.servers(C)
                self.assertNotIn("hidden", str(err.exception))

    def test_refuse_admin_wrong_password_mode(self):
        self.api.__pillar__ = {
            "onec": {"credentials": {"boss": {"user": "boss", "password": "protected"}}}
        }
        with (
            patch.object(
                self.api,
                "_run",
                return_value="name : boss\nauth : os\nread-only : yes\n\ndata-version : abc",
            ),
            self.assertRaises(ValueError),
        ):
            self.api.admin_present("boss", "boss", auth="boss", test=False)

    def test_partial_change_reporting(self):
        from saltext.onec.states import onec_rac as state

        state.__opts__["test"] = False

        def fail(**kwargs):
            raise self.api._Failed(
                "Unconfirmed create; inspect registration and physical DB before another apply"
            )

        state.__salt__ = {"onec_rac.infobase_present": fail}
        result = state.infobase_present("lab", C, "localhost", "lab")
        self.assertFalse(result["result"])
        self.assertIn("physical DB", result["comment"])

    def test_unregistration_after_lost_reply(self):
        a = self.api
        listing = f"infobase : {S}\nname : demo"
        with patch.object(
            a, "_run", side_effect=[listing, "", "", listing, a._Failed("lost"), ""]
        ) as run:
            self.assertTrue(
                a.infobase_absent("demo", C, S, test=False)["reconciled_after_error"]
            )
            self.assertEqual(sum("drop" in c.args[0] for c in run.call_args_list), 1)
        for last in [listing, listing.replace(S, C), a._Failed("read error")]:
            with (
                patch.object(
                    a,
                    "_run",
                    side_effect=[listing, "", "", listing, a._Failed("lost"), last],
                ) as run,
                self.assertRaises(RuntimeError),
            ):
                a.infobase_absent("demo", C, S, test=False)
            self.assertEqual(run.call_count, 6)

    def test_reject_incomplete_registration_list(self):
        with (
            patch.object(self.api, "_run", return_value="data-version : abc") as run,
            self.assertRaises(ValueError),
        ):
            self.api.infobase_present("lab", C, "localhost", "lab", test=False)
        self.assertEqual(run.call_count, 1)

    def test_admin_removal_after_lost_reply(self):
        a = self.api
        a.__pillar__ = {
            "onec": {"credentials": {"boss": {"user": "boss", "password": "protected"}}}
        }
        data = "name : boss\nread-only : no\n\nname : other\nread-only : no\n\ndata-version : abc"
        with patch.object(
            a,
            "_run",
            side_effect=[
                data,
                a._Failed("lost"),
                "name : boss\nread-only : no\n\ndata-version : def",
            ],
        ) as run:
            self.assertTrue(
                a.admin_absent("other", C, "boss", False)["reconciled_after_error"]
            )
            self.assertEqual(run.call_count, 3)

    def test_session_closed_concurrently(self):
        a = self.api
        row = f"session : {S}\ninfobase : {C}\nsession-id : 10\napp-id : 1CV8C"
        with patch.object(
            a,
            "_run",
            side_effect=[row, row, a._Failed("lost"), ""],
        ) as run:
            # Concurrent exit confirms absence, not that terminate succeeded.
            with self.assertRaisesRegex(a._Failed, "RAC_FAILED:") as failure:
                a.terminate_session(C, S, confirm=S)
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
        with patch.object(a, "_run", side_effect=[row, row, "", ""]) as run:
            self.assertTrue(a.terminate_session(C, S, confirm=S))
            self.assertEqual(run.call_count, 4)
