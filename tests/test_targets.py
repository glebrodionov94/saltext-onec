import unittest
from unittest.mock import Mock, patch

import pytest

from saltext.onec.states import (
    onec_admin,
    onec_cluster,
    onec_infobase,
    onec_rule,
    onec_server,
)

pytestmark = pytest.mark.usefixtures("private_minion")

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"


class Targets(unittest.TestCase):
    def setUp(self):
        self.listing = Mock(return_value=[{"cluster": C, "name": "only"}])
        self.call = Mock(return_value={})
        self.env = {"onec_cluster.list": self.listing}
        self.env.update(
            {
                fn: self.call
                for fn in (
                    "onec_admin.ensure",
                    "onec_admin.remove",
                    "onec_server.update",
                    "onec_cluster.update",
                    "onec_infobase.ensure",
                    "onec_infobase.unregister",
                    "onec_rule.reconcile",
                )
            }
        )
        for mod in (onec_admin, onec_cluster, onec_server, onec_infobase, onec_rule):
            for k, v in [
                ("__salt__", self.env),
                ("__opts__", {**mod.__opts__, "test": False}),
            ]:
                change = patch.object(mod, k, v)
                change.start()
                self.addCleanup(change.stop)

    def test_auto_for_every_cluster_state(self):
        for func in [
            lambda: onec_server.managed(
                "w", server=S, settings={"connections_limit": 256}
            ),
            lambda: onec_rule.managed("r", server=S, rules=[]),
            lambda: onec_infobase.present("b", db_server="localhost", db_name="demo"),
            lambda: onec_infobase.absent("b", infobase=S),
            lambda: onec_cluster.managed("c", settings={"name": "test"}),
            lambda: onec_admin.present("admin", credential="admin", scope="cluster"),
            lambda: onec_admin.absent("admin", scope="cluster"),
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
                onec_infobase.__opts__["test"] = dry
                ret = onec_infobase.absent("db", infobase=S)
                self.assertIs(ret["result"], False)
                self.assertFalse(ret["changes"])
                self.assertIn("cluster", ret["comment"])
        self.call.assert_not_called()

    def test_connection_error_does_not_trigger_write(self):
        self.listing.side_effect = RuntimeError("sensitive")
        ret = onec_cluster.managed("c", settings={"name": "demo"})
        self.assertFalse(ret["result"])
        self.assertNotIn("sensitive", str(ret))
        self.call.assert_not_called()

    def test_explicit_and_agent_scope(self):
        onec_admin.present("u", scope="agent", credential="a")
        self.assertIsNone(self.call.call_args.kwargs["cluster"])
        onec_admin.absent("u", scope="agent")
        self.assertIsNone(self.call.call_args.kwargs["cluster"])
        onec_admin.present("u", scope="cluster", credential="a", cluster=C)
        self.assertEqual(self.call.call_args.kwargs["cluster"], C)
        onec_server.managed("s", {"connections_limit": 25}, cluster=C, server=S)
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
                onec_admin.absent("u", scope=scope, cluster=cluster)["result"]
            )
        self.call.assert_not_called()
        self.listing.assert_not_called()

    def test_worker_by_host_port(self):
        listing = Mock(
            return_value=[
                {"server": C, "agent_host": "HOST", "agent_port": "1640"},
                {"server": S, "agent_host": "host", "agent_port": "1540"},
            ]
        )
        self.env["onec_server.list"] = listing
        for fn, extra in [
            (onec_server.managed, {"settings": {"connections_limit": 250}}),
            (onec_rule.managed, {"rules": []}),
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
        self.env["onec_server.list"] = Mock(
            return_value=[
                {"server": uid, "agent_host": "srv", "agent_port": "1540"}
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
            ret = onec_rule.managed("x", rules=[], prune=True, **args)
            self.assertFalse(ret["result"])
            self.assertFalse(ret["changes"])
        self.call.assert_not_called()
