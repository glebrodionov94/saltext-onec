import unittest
from importlib import import_module
from unittest.mock import Mock, patch

import pytest

pytestmark = pytest.mark.usefixtures("private_minion")

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"


def load(name, kind="modules"):
    return import_module("saltext.onec." + kind + ".onec_" + name)


class Resources(unittest.TestCase):
    def test_client_isolated(self):
        from saltext.onec.clients.rac import RacClient
        from saltext.onec.utils.parser import canonical_id

        self.assertEqual(canonical_id(C.upper()), C)
        client = RacClient(
            {},
            {
                "onec": {
                    "credentials": {"boss": {"user": "Admin", "password": "protected"}}
                }
            },
        )
        self.assertEqual(
            client.auth("boss", "agent"),
            ["--agent-user=Admin", "--agent-pwd=protected"],
        )
        self.assertNotIn("protected", repr(client))
        self.assertEqual(client.auth(None), [])
        with self.assertRaises(ValueError):
            client.auth("boss", "unknown")

    def test_modules(self):
        for name, fns in {
            "admin": "list_ ensure remove",
            "cluster": "list_ info update",
            "server": "list_ info update",
            "infobase": "list_ info exists ensure update unregister",
            "rule": "list_ reconcile apply",
            "session": "list_ terminate",
        }.items():
            mod = load(name)
            self.assertEqual(mod.__func_alias__["list_"], "list")
            for fn in fns.split():
                self.assertTrue(callable(getattr(mod, fn)))

    def test_infobase_state_is_not_create(self):
        state = load("infobase", "states")
        fn = Mock(return_value={"scheduled_jobs_deny": {"old": "off", "new": "on"}})
        listing = Mock(return_value=[{"cluster": C}])
        env = {"onec_cluster.list": listing, "onec_infobase.update": fn}
        with (
            patch.object(state, "__salt__", env),
            patch.object(state, "__opts__", {"test": True}),
        ):
            ret = state.managed("ERP", scheduled_jobs_deny=True)
            self.assertIsNone(ret["result"], ret)
            listing.assert_called_once_with(profile=fn.call_args.kwargs["profile"])
            self.assertEqual(fn.call_args.kwargs["cluster"], C)
            self.assertTrue(fn.call_args.kwargs["test"])

    def test_no_silent_creation(self):
        from saltext.onec.clients.rac import RacClient

        with (
            patch.object(RacClient, "run", return_value="") as run,
            self.assertRaisesRegex(ValueError, "NOT_FOUND"),
        ):
            load("infobase").update("ERP", C, scheduled_jobs_deny=True, test=False)
        self.assertEqual(run.call_count, 1)

    def test_collision_and_snake(self):
        from saltext.onec.utils.normalization import options

        self.assertEqual(
            options({"port_range": "1560:1591"}), {"port-range": "1560:1591"}
        )
        with self.assertRaises(ValueError):
            options({"port_range": "a", "port-range": "b"})

    def test_admin_requires_scope(self):
        mod = load("admin", "states")
        self.assertFalse(mod.present("admin", credential="admin")["result"])
        self.assertFalse(mod.absent("admin")["result"])

    def test_read_only_admin_and_os(self):
        from saltext.onec.clients.rac import RacClient

        mod = load("admin")
        with patch.object(
            mod,
            "__pillar__",
            {
                "onec": {
                    "credentials": {
                        "boss": {"user": "boss", "password": "protected"},
                        "reader": {"user": "r", "password": "protected"},
                    }
                }
            },
        ):
            with (
                patch.object(
                    RacClient, "run", return_value="data-version : abc"
                ) as call,
                self.assertRaises(ValueError),
            ):
                mod.ensure(
                    "r",
                    "agent",
                    credential="reader",
                    read_only=True,
                    bootstrap=True,
                    test=False,
                )
            call.assert_not_called()
            with patch.object(
                RacClient,
                "run",
                return_value="name : boss\nauth : pwd\nread-only : no\n\ndata-version : abc",
            ) as run:
                self.assertTrue(
                    mod.ensure(
                        "os",
                        "cluster",
                        cluster=C,
                        auth="boss",
                        os_user="DOMAIN\\user",
                        test=True,
                    )
                )
                self.assertEqual(run.call_count, 1)

    def test_rules_and_server_settings(self):
        from saltext.onec.clients.rac import RacClient

        with patch.object(RacClient, "run", return_value="data-version : abc"):
            change = load("rule").reconcile(C, S, [{"rule_type": "auto"}])
            self.assertEqual(change["new"][0]["rule_type"], "auto")
        with patch.object(
            RacClient,
            "run",
            return_value=f"server : {S}\nconnections-limit : 200\ndata-version : abc",
        ):
            self.assertIn(
                "connections_limit",
                load("server").update(C, S, {"connections_limit": 100}),
            )

    def test_session_protect_service(self):
        from saltext.onec.clients.rac import RacClient

        with (
            patch.object(
                RacClient, "run", return_value=f"session : {S}\napp-id : RAS"
            ) as run,
            self.assertRaises(ValueError),
        ):
            load("session").terminate(C, S, confirm=S)
        self.assertEqual(run.call_count, 1)

    def test_cluster_identity(self):
        from saltext.onec.clients.rac import RacClient

        mod = load("cluster")
        existing = f"cluster : {C}\nname : Active\nhost : srv\nport : 1541"
        new = f"cluster : {S}\nname : QA\nhost : srv\nport : 1741"
        with patch.object(
            RacClient,
            "run",
            side_effect=[existing, "cluster : " + S, existing + "\n\n" + new],
        ) as run:
            self.assertEqual(mod.ensure("QA", "srv", 1741, test=False)["cluster"], S)
            self.assertEqual(run.call_count, 3)
        with patch.object(RacClient, "run", return_value=existing) as run:
            self.assertFalse(mod.ensure("Active", "SRV", 1541, test=False))
            with self.assertRaises(ValueError):
                mod.ensure("Active", "SRV", 1841, test=False)
            with self.assertRaises(ValueError):
                mod.remove("Active", C, C, test=False)
            self.assertTrue(
                all(
                    call.args[0][:2] == ["cluster", "list"]
                    for call in run.call_args_list
                )
            )
        with (
            patch.object(
                RacClient,
                "run",
                side_effect=[existing + "\n\n" + new, f"infobase : {C}\nname : ERP"],
            ) as run,
            self.assertRaises(ValueError),
        ):
            mod.remove("QA", S, S, test=False)
        self.assertEqual(run.call_count, 2)

    def test_agent_settings(self):
        from saltext.onec.clients.rac import RacClient

        mod = load("agent")
        row = "host : srv\nport : 1540\nmax-unsuccessful-agent-user-auth-attempts-count : 10\nagent-user-auth-lock-duration : 900"
        with patch.object(
            RacClient, "run", side_effect=[row, row, "", row.replace("900", "950")]
        ) as run:
            self.assertIn(
                "agent_user_auth_lock_duration",
                mod.update({"agent_user_auth_lock_duration": 950}, test=False),
            )
            self.assertNotIn(
                "--max-unsuccessful-agent-user-auth-attempts-count=10",
                run.call_args_list[2].args[0],
            )
        for bad in (False, -1, 0, "10"):
            with self.assertRaises(ValueError):
                mod.update({"agent_user_auth_lock_duration": bad})

    def test_admin_list_must_retain_writer(self):
        from saltext.onec.clients.rac import RacClient

        mod = load("admin")
        with patch.object(
            mod,
            "__pillar__",
            {
                "onec": {
                    "credentials": {"boss": {"user": "boss", "password": "protected"}}
                }
            },
        ):
            with (
                patch.object(
                    RacClient,
                    "run",
                    return_value="name : new\nread-only : no\n\nname : second\nread-only : no\n\ndata-version : abc",
                ) as run,
                self.assertRaises(ValueError),
            ):
                mod.remove("new", "cluster", cluster=C, auth="boss", test=False)
            self.assertEqual(run.call_count, 1)

    def test_unverified_cluster_reader_refused_before_any_rac_call(self):
        from saltext.onec.clients.rac import RacClient

        mod = load("admin")
        with (
            patch.object(RacClient, "run") as call,
            self.assertRaisesRegex(ValueError, "READ_ONLY_UNVERIFIED"),
        ):
            mod.ensure(
                "os-reader",
                "cluster",
                cluster=C,
                os_user="reader",
                read_only=True,
                test=False,
            )
        call.assert_not_called()

    def test_health_is_fail_closed(self):
        mod = load("health")
        services = {
            "onec.version": Mock(return_value="8.5.4.2072"),
            "onec_agent.version": Mock(return_value="8.5.4.2072"),
            "onec_cluster.list": Mock(return_value=[{"cluster": C}]),
            "onec_server.list": Mock(
                return_value=[
                    {"server": S, "status": "active", "enabled": "yes", "using": "main"}
                ]
            ),
        }
        with patch.object(mod, "__salt__", services):
            self.assertTrue(mod.check()["healthy"])
            services["onec_server.list"].return_value = []
            self.assertFalse(mod.check()["healthy"])
            services["onec_cluster.list"].return_value = [
                {"cluster": C},
                {"cluster": S},
            ]
            self.assertFalse(mod.check()["healthy"])
            services["onec.version"].side_effect = RuntimeError("sensitive")
            ret = mod.check(cluster=C)
            self.assertFalse(ret["healthy"])
            self.assertNotIn("sensitive", str(ret))

    def test_exact_agent_standard_call_fingerprint(self):
        from saltext.onec.clients.clusters import _agent_call

        data = {
            "application": "AgentStandardCall",
            "session-number": "0",
            "conn-id": "0",
            "infobase": "00000000-0000-0000-0000-000000000000",
            "process": C,
        }
        self.assertTrue(_agent_call(data))
        for key in data:
            with self.subTest(key=key):
                self.assertFalse(_agent_call({**data, key: "different"}))
                self.assertFalse(
                    _agent_call({k: v for k, v in data.items() if k != key})
                )

    def test_worker_lifecycle(self):
        mod = load("server", "states")
        calls = Mock(return_value={"created": True})
        env = {
            "onec_server.ensure": calls,
            "onec_server.remove": calls,
            "onec_server.enable": calls,
            "onec_server.disable": calls,
        }
        with (
            patch.object(mod, "__salt__", env),
            patch.object(mod, "__opts__", {"test": True}),
        ):
            self.assertIsNone(
                mod.present("node", 1640, "1660:1691", cluster=C)["result"]
            )
            self.assertTrue(calls.call_args.kwargs["test"])
            self.assertEqual(calls.call_args.kwargs["agent_host"], "node")
            for fun in (mod.enabled, mod.disabled):
                self.assertIsNone(fun("node", server=S, cluster=C)["result"])
                self.assertEqual(calls.call_args.kwargs["server"], S)
            self.assertIsNone(
                mod.absent("node", server=S, confirm=S, cluster=C)["result"]
            )

    def test_worker_role_change_refused_even_in_plan(self):
        from saltext.onec.clients import settings
        from saltext.onec.utils.transport import SettingsError

        client = Mock()
        client.auth.return_value = []
        for test in (False, True):
            for old, new in [("main", "normal"), ("normal", "main")]:
                with patch.object(
                    settings, "_one", return_value={"using": old, "data-version": "af"}
                ):
                    with self.assertRaisesRegex(SettingsError, "ROLE_CHANGE"):
                        settings.server_managed(client, C, S, {"using": new}, test=test)
                    self.assertEqual(
                        settings.server_managed(
                            client, C, S, {"using": old}, test=test
                        ),
                        {},
                    )
        client.run.assert_not_called()

    def test_resource_does_not_kill_system_sessions(self):
        from saltext.onec.clients.rac import RacClient

        session = load("session")
        for app in ("RAS", "JobScheduler", "BackgroundJob", "unknown", ""):
            with patch.object(
                RacClient, "run", return_value=f"session : {S}\napp-id : {app}"
            ) as call:
                with self.assertRaisesRegex(ValueError, "service"):
                    session.terminate(C, S, confirm=S)
                self.assertEqual(call.call_count, 1)

    def test_signal_is_not_generic_rejection(self):
        from saltext.onec.utils import transport

        conn = Mock()
        conn.binary.return_value.is_file.return_value = True
        conn.encoding = "utf-8"
        with patch.object(transport, "_capture", return_value=(-11, b"", b"private")):
            with self.assertRaisesRegex(
                transport.CommandError, "IBCMD_SIGNAL: 11"
            ) as err:
                transport.run(conn, "ibcmd", [])
            self.assertNotIn("private", str(err.exception))

    def test_scoped_storage_and_services(self):
        from saltext.onec.clients.rac import RacClient

        storage = load("storage")
        service = load("service")
        for fn, mode, key, params, scope in [
            (
                storage.list_,
                "binary-data-storage",
                "storage",
                {"infobase": S},
                "infobase",
            ),
            (
                service.server_settings,
                "service-setting-server",
                "setting",
                {"server": S},
                "server",
            ),
            (service.cluster_settings, "service-setting-cluster", "setting", {}, None),
        ]:
            fields = (
                "service : 18\ninfobase-name : ERP\nactive : no"
                if key == "setting"
                else "name : Test"
            )
            with patch.object(
                RacClient,
                "run",
                return_value=f"{key} : {S}\n{fields}\nsecret : private",
            ) as run:
                result = fn(C, **params)
                self.assertEqual(result[0][key], S)
                self.assertNotIn("private", str(result))
                self.assertEqual(
                    run.call_args.args[0][:3], [mode, "list", "--cluster=" + C]
                )
                if scope:
                    self.assertIn("--" + scope + "=" + S, run.call_args.args[0])
            with patch.object(RacClient, "run", return_value="broken"):
                with self.assertRaises(ValueError):
                    fn(C, **params)
        with patch.object(RacClient, "run") as run:
            with self.assertRaises(ValueError):
                storage.list_(C, None)
            with self.assertRaises(ValueError):
                service.server_settings(C, None)
            run.assert_not_called()

    def test_invalid_pillar_structure_is_operator_error(self):
        from saltext.onec.utils.credentials import credential
        from saltext.onec.utils.transport import SettingsError

        for pillar in (
            None,
            {"onec": None},
            {"onec": {"credentials": ["private"]}},
            {"onec": {"credentials": None}},
        ):
            with self.assertRaises(SettingsError) as err:
                credential(pillar, "operator")
            self.assertNotIn("private", str(err.exception))
