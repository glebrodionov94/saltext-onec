import unittest
from unittest.mock import patch

import pytest

from saltext.onec.clients.rac import RacClient
from saltext.onec.modules import onec_infobase as mod
from saltext.onec.states import onec_infobase as state
from saltext.onec.utils.transport import CommandError

pytestmark = pytest.mark.usefixtures("private_minion")

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"
LIST = f"infobase : {S}\nname : demo"
INFO = (
    LIST
    + "\ndb-name : pgdemo\ndbms : PostgreSQL\ndb-server : host\nlicense-distribution : deny\ndata-version : abc"
)


class InfobaseTests(unittest.TestCase):
    def apply(self, **params):
        return mod.ensure("demo", C, "host", "pgdemo", test=False, **params)

    def test_create_verifies_returned_uuid(self):
        with (
            patch.object(
                RacClient, "run", side_effect=["", "infobase : " + C, LIST, INFO]
            ) as run,
            self.assertRaisesRegex(RuntimeError, "RAC_IDENTITY_CONFLICT"),
        ):
            self.apply(create_database=True)
        self.assertEqual(sum("create" in c.args[0] for c in run.call_args_list), 1)

    def test_create_without_acknowledgement_is_marked(self):
        with patch.object(RacClient, "run", side_effect=["", "", LIST, INFO]):
            result = self.apply()
            self.assertTrue(result["reconciled_without_uuid"])

    def test_license_independent_of_db_creation(self):
        for create, license_flag in [(True, False), (False, True), (True, None)]:
            info = INFO.replace("deny", "allow") if license_flag else INFO
            with patch.object(
                RacClient, "run", side_effect=["", "infobase : " + S, LIST, info]
            ) as run:
                self.apply(create_database=create, license_distribution=license_flag)
                args = run.call_args_list[1].args[0]
                self.assertEqual("--create-database" in args, create)
                flags = [x for x in args if x.startswith("--license-distribution")]
                self.assertEqual(
                    flags,
                    []
                    if license_flag is None
                    else [
                        "--license-distribution="
                        + ("allow" if license_flag else "deny")
                    ],
                )

    def test_license_only_diff(self):
        info = INFO.replace("deny", "allow")
        with patch.object(
            RacClient, "run", side_effect=[LIST, INFO, "", info, LIST, info]
        ) as run:
            self.assertEqual(
                self.apply(license_distribution=True),
                {
                    "target": {"cluster": C, "name": "demo", "infobase": S},
                    "license_distribution": {"old": "deny", "new": "allow"},
                },
            )
            self.assertEqual(self.apply(license_distribution=True), {})
            self.assertEqual(sum("update" in c.args[0] for c in run.call_args_list), 1)
            self.assertIn("--data-version=abc", run.call_args_list[2].args[0])
            self.assertNotIn("--create-database", run.call_args_list[2].args[0])
        with patch.object(RacClient, "run") as run, self.assertRaises(ValueError):
            self.apply(license_distribution="false")
        run.assert_not_called()

    def test_uncertain_create_pins_first_observed_uuid(self):
        with (
            patch.object(
                RacClient,
                "run",
                side_effect=[
                    "",
                    CommandError("RAC_TIMEOUT: hidden"),
                    LIST,
                    CommandError("read failed"),
                    LIST.replace(S, C),
                    INFO.replace(S, C),
                ],
            ) as run,
            patch("time.sleep"),
            self.assertRaisesRegex(RuntimeError, "RAC_IDENTITY_CONFLICT"),
        ):
            self.apply(create_database=True)
        self.assertEqual(sum("create" in c.args[0] for c in run.call_args_list), 1)

    def test_salt_delayed_verification_and_sanitized_reason(self):
        responses = [
            "",
            CommandError("RAC_TIMEOUT: hidden"),
            "",
            CommandError("offline"),
            "",
            LIST,
            INFO,
        ]
        with (
            patch.object(state, "__salt__", {"onec_infobase.ensure": mod.ensure}),
            patch.dict(state.__opts__, {"test": False}),
            patch.object(RacClient, "run", side_effect=responses) as run,
            patch("time.sleep") as sleep,
        ):
            result = state.present(
                "demo", "host", "pgdemo", cluster=C, verify_delays=[1, 3, 7]
            )
        self.assertIs(result["result"], True)
        self.assertEqual(result["changes"]["write_error"], "RAC_TIMEOUT")
        self.assertEqual(result["changes"]["infobase"], S)
        self.assertNotIn("hidden", str(result))
        self.assertIn("RAC_TIMEOUT", result["comment"])
        self.assertEqual([x.args[0] for x in sleep.call_args_list], [1, 3, 7])
        self.assertEqual(sum("create" in c.args[0] for c in run.call_args_list), 1)

    def test_bad_verification_schedule_never_writes(self):
        with patch.object(RacClient, "run") as run:
            for delays in (
                True,
                "10",
                [False],
                [0],
                [-1],
                [1.5],
                [61],
                [1] * 11,
                [60] * 6,
            ):
                with self.assertRaisesRegex(ValueError, "VERIFY_DELAYS"):
                    mod.ensure(
                        "demo", C, "host", "pgdemo", verify_delays=delays, test=False
                    )
        run.assert_not_called()

    def test_unconfirmed_write_uses_safe_code_and_no_retry(self):
        with patch.object(RacClient, "run") as run:
            run.side_effect = ["", CommandError("private-details: password"), ""]
            with self.assertRaisesRegex(
                RuntimeError, "RAC_UNCONFIRMED.*RAC_FAILED"
            ) as err:
                mod.ensure("demo", C, "host", "pgdemo", verify_delays=[], test=False)
            self.assertNotIn("private", str(err.exception))
            self.assertEqual(run.call_count, 3)
