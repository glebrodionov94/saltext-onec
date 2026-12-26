import unittest
from unittest.mock import patch

from saltext.onec.modules import onec

GENERAL = "help     Help\nserver    Working servers\ncluster   Clusters\nprofile    Security\n"
CLUSTER = """
    --help | -h
    cluster
    admin
            list
                --get-data-version
            register
                --name=<name>
                --auth=pwd[,os]
        --cluster=<uuid>
        --cluster-user=<name>
    update
        --cluster=<uuid>
        --agent-user=<name>
        --data-version=<version>
"""


class Capabilities(unittest.TestCase):
    def test_inventory(self):
        with patch.object(onec, "_run", side_effect=["8.5.4.2072", GENERAL]) as runner:
            info = onec.capabilities(profile="green")
            self.assertEqual(info["version"], "8.5.4.2072")
            self.assertEqual(info["modes"], ["cluster", "profile", "server"])
            self.assertEqual(runner.call_args.args, ("rac", ["help"]))
            self.assertEqual(runner.call_args.kwargs["profile"], "green")

    def test_nested_options(self):
        with patch.object(
            onec, "_run", side_effect=["8.5.4.2072", GENERAL, CLUSTER]
        ) as runner:
            info = onec.capabilities(mode="cluster")
        commands = info["commands"]
        self.assertEqual(
            commands["admin list"], ["cluster", "cluster-user", "get-data-version"]
        )
        self.assertEqual(
            commands["admin register"], ["auth", "cluster", "cluster-user", "name"]
        )
        self.assertEqual(commands["update"], ["agent-user", "cluster", "data-version"])
        self.assertEqual(runner.call_args.args, ("rac", ["help", "cluster"]))

    def test_never_execute_unlisted_mode(self):
        for mode in ("server remove", "--version", "unknown", "", False):
            with (
                patch.object(
                    onec, "_run", side_effect=["8.5.4.2072", GENERAL]
                ) as runner,
                self.assertRaises(ValueError),
            ):
                onec.capabilities(mode=mode)
            self.assertLessEqual(runner.call_count, 2)

    def test_unparseable_help_fails(self):
        for detail in [
            "    server\n",
            "    wrong\n    update\n",
            "    server\n    update\n    update\n",
        ]:
            with (
                patch.object(onec, "_run", side_effect=["8.5.4.2072", GENERAL, detail]),
                self.assertRaisesRegex(ValueError, "RAC_HELP"),
            ):
                onec.capabilities(mode="server")
