import unittest
from unittest.mock import Mock, patch

import pytest

from saltext.onec.states import onec as legacy
from saltext.onec.states import onec_rac as state

pytestmark = pytest.mark.usefixtures("private_minion")

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"


class Targets(unittest.TestCase):
    def setUp(self):
        self.listing = Mock(return_value=[{"cluster": C, "name": "only"}])
        self.call = Mock(return_value={})
        for mod in (state, legacy):
            env = {"onec.clusters": self.listing, "onec.rename_cluster": self.call}
            env.update(
                {
                    "onec_rac." + fn: self.call
                    for fn in (
                        "admin_present",
                        "admin_absent",
                        "server_managed",
                        "cluster_managed",
                        "infobase_present",
                        "infobase_absent",
                        "rules_managed",
                    )
                }
            )
            for k, v in [
                ("__salt__", env),
                ("__opts__", {**mod.__opts__, "test": False}),
            ]:
                change = patch.object(mod, k, v)
                change.start()
                self.addCleanup(change.stop)

    def test_auto_for_every_cluster_state(self):
        for func in [
            lambda: state.server_managed(
                "w", server=S, settings={"connections-limit": 256}
            ),
            lambda: state.rules_managed("r", server=S, desired=[]),
            lambda: state.infobase_present("b", db_server="localhost", db_name="demo"),
            lambda: state.infobase_absent("b", infobase=S),
            lambda: state.cluster_managed("c", settings={"name": "test"}),
            lambda: state.admin_present("admin", "admin", scope="cluster"),
            lambda: state.admin_absent("admin", scope="cluster"),
        ]:
            self.listing.reset_mock()
            self.call.reset_mock()
            result = func()
            self.assertTrue(result["result"], result)
            self.assertIn(C, result["comment"])
            selection = self.call.call_args.kwargs["profile"]
            self.listing.assert_called_once_with(profile=selection)
            self.assertIs(self.listing.call_args.kwargs["profile"], selection)
            self.assertEqual(self.call.call_args.kwargs["cluster"], C)
        self.assertTrue(legacy.cluster_named("demo")["result"])
        self.assertEqual(self.call.call_args.args[0], C)

    def test_fail_closed(self):
        for rows in [
            [],
            [{"cluster": C}, {"cluster": S}],
            [{}],
            [{"cluster": "wrong"}],
            None,
        ]:
            self.listing.return_value = rows
            for dry in (True, False):
                state.__opts__["test"] = dry
                ret = state.infobase_absent("db", infobase=S)
                self.assertIs(ret["result"], False)
                self.assertFalse(ret["changes"])
                self.assertIn("cluster", ret["comment"])
        self.call.assert_not_called()

    def test_connection_error_does_not_trigger_write(self):
        self.listing.side_effect = RuntimeError("sensitive")
        ret = state.cluster_managed("c", settings={"name": "demo"})
        self.assertFalse(ret["result"])
        self.assertNotIn("sensitive", str(ret))
        self.call.assert_not_called()

    def test_explicit_and_agent_scope(self):
        state.admin_present("u", "a")
        self.assertIsNone(self.call.call_args.kwargs["cluster"])
        state.admin_absent("u", scope="agent")
        self.assertIsNone(self.call.call_args.kwargs["cluster"])
        state.admin_present("u", "a", cluster=C)
        self.assertEqual(self.call.call_args.kwargs["cluster"], C)
        state.server_managed("s", C, S, {"connections-limit": 25})
        self.assertEqual(self.call.call_args.kwargs["cluster"], C)
        self.listing.assert_not_called()
        self.call.reset_mock()
        for scope, cluster in [
            ("agent", C),
            ("invalid", None),
            ("cluster", ""),
            (None, False),
        ]:
            self.assertFalse(
                state.admin_absent("u", scope=scope, cluster=cluster)["result"]
            )
        self.call.assert_not_called()
        self.listing.assert_not_called()

    def test_worker_by_host_port(self):
        listing = Mock(
            return_value=[
                {"server": C, "agent-host": "HOST", "agent-port": "1640"},
                {"server": S, "agent-host": "host", "agent-port": "1540"},
            ]
        )
        state.__salt__["onec_rac.servers"] = listing
        for fn, extra in [
            (state.server_managed, {"settings": {"connections-limit": 250}}),
            (state.rules_managed, {"desired": []}),
        ]:
            ret = fn(
                "job",
                agent_host="Host",
                agent_port=1540,
                auth="role",
                profile="green",
                **extra,
            )
            self.assertTrue(ret["result"], ret)
            self.assertIn(S, ret["comment"])
            self.assertEqual(self.call.call_args.kwargs["server"], S)
            self.assertEqual(self.call.call_args.kwargs["profile"], "green")
            self.assertEqual(
                listing.call_args.kwargs,
                {"cluster": C, "auth": "role", "profile": "green"},
            )
            self.listing.assert_called_with(profile="green")

    def test_worker_target_conflicts(self):
        state.__salt__["onec_rac.servers"] = Mock(
            return_value=[
                {"server": uid, "agent-host": "srv", "agent-port": "1540"}
                for uid in (C, S)
            ]
        )
        for args in [
            {"agent_host": "srv", "agent_port": 1540},
            {"agent_host": "srv", "agent_port": 1640},
            {"server": C, "agent_host": "srv", "agent_port": 1540},
            {"agent_host": "srv"},
            {"agent_port": 1540},
            {"agent_host": "srv", "agent_port": True},
            {},
        ]:
            ret = state.rules_managed("x", desired=[], prune=True, **args)
            self.assertFalse(ret["result"])
            self.assertFalse(ret["changes"])
        self.call.assert_not_called()
