import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from saltext.onec.modules import onec, onec_admin, onec_cluster, onec_server
from saltext.onec.states import onec_cluster as state

C = "abcdef01-1234-4321-8123-123456789abc"


class TransportTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="onec путь ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root / "calls"
        self.p = {"bin_dir": str(self.root), "ras": "localhost:2645"}
        self.opts = {
            "cachedir": str(self.root),
            "onec": {
                "profiles": {
                    "blue": self.p,
                    "green": dict(self.p, ras="localhost:9945"),
                }
            },
        }
        for mod in (onec, onec_admin, onec_cluster, onec_server):
            mock = patch.object(mod, "__opts__", self.opts)
            mock.start()
            self.addCleanup(mock.stop)
        self.fake('print("cluster : ' + C + '\\nname : Лаборатория")')

    def fake(self, body):
        tool = self.root / "rac"
        tool.write_text(
            "#!/usr/bin/python3\nimport sys,time,pathlib\nroot=pathlib.Path(__file__).parent\nwith (root/'calls').open('a') as f: print(sys.argv[-1],file=f)\n"
            + body
            + "\n"
        )
        tool.chmod(0o700)

    def test_select_and_default(self):
        self.assertEqual(onec_cluster.list_(profile="green")[0]["cluster"], C)
        self.opts["onec"]["default_profile"] = "blue"
        self.assertEqual(onec_cluster.list_()[0]["name"], "Лаборатория")
        del self.opts["onec"]["profiles"]["blue"]
        del self.opts["onec"]["default_profile"]
        onec_cluster.list_()
        self.assertEqual(
            self.log.read_text().splitlines(),
            ["localhost:9945", "localhost:2645", "localhost:9945"],
        )

    def test_fail_closed(self):
        for profile in (None, "not-configured", "", False):
            with self.assertRaisesRegex(ValueError, "PROFILE"):
                onec_cluster.list_(profile=profile)
        for bad in [
            {"ras": None},
            {"ras": "host:99999"},
            {"bin_dir": "relative"},
            {"timeout": False},
            {"typo": 1},
        ]:
            self.opts["onec"]["profiles"]["test"] = {**self.p, **bad}
            with self.assertRaises(ValueError):
                onec_cluster.list_(profile="test")
        self.assertFalse(self.log.exists())

    def test_state_binds_every_call_to_same_profile(self):
        self.fake(f"""if sys.argv[2]=='update':
 (root/'done').touch()
else:
 print('cluster : '+{C!r})
 print('name :', 'new' if (root/'done').exists() else 'old')
 if '--get-data-version' in sys.argv: print('data-version : abc')""")
        env = {
            "onec_cluster.list": onec_cluster.list_,
            "onec_cluster.update": onec_cluster.update,
        }
        with (
            patch.object(state, "__salt__", env),
            patch.object(
                state, "__opts__", {"test": False, "cachedir": str(self.root)}
            ),
        ):
            result = state.managed("label", settings={"name": "new"}, profile="green")
            self.assertIs(result["result"], True, result)
            self.assertEqual(result["changes"], {"name": {"old": "old", "new": "new"}})
        self.assertEqual(self.log.read_text().splitlines(), ["localhost:9945"] * 4)

    def test_errors_never_expose_output(self):
        for msg, code in [
            (
                "Администратор центрального сервера не аутентифицирован",
                "RAC_AUTH_AGENT",
            ),
            ("Администратор кластера не аутентифицирован", "RAC_AUTH_CLUSTER"),
            ("Ошибка разбора параметра:", "RAC_UNSUPPORTED"),
            ("Connection refused", "RAS_UNAVAILABLE"),
            ("failure", "RAC_FAILED"),
        ]:
            with self.subTest(code=code):
                self.fake(f'print({msg!r},"secret-value",file=sys.stderr);sys.exit(1)')
                with self.assertRaisesRegex(RuntimeError, code) as exc:
                    onec_server.list_(C, profile="blue")
                self.assertNotIn("secret-value", str(exc.exception))

    def test_real_timeout_and_bad_encoding(self):
        for script, code in [
            ("sys.stdout.buffer.write(bytes([255]))", "RAC_DECODE"),
            ("time.sleep(3)", "RAC_TIMEOUT"),
        ]:
            self.p["timeout"] = 0.35
            self.fake(script)
            with self.assertRaisesRegex(RuntimeError, code):
                onec_server.list_(C, profile="blue")

    def test_limit_both_streams(self):
        self.p["max_output_bytes"] = 4096
        for stream in ("stdout", "stderr"):
            self.fake('print("x"*200000,file=sys.' + stream + ")")
            with self.assertRaisesRegex(RuntimeError, "RAC_OUTPUT_LIMIT"):
                onec_server.list_(C, profile="blue")

    def test_bootstrap_transport_error_never_sends_login(self):
        self.fake('print("Connection refused",file=sys.stderr); sys.exit(1)')
        with (
            patch.object(
                onec_admin,
                "__pillar__",
                {
                    "onec": {
                        "credentials": {
                            "boss": {"user": "boss", "password": "protected"}
                        }
                    }
                },
            ),
            self.assertRaisesRegex(RuntimeError, "RAS_UNAVAILABLE"),
        ):
            onec_admin.ensure(
                "boss",
                scope="agent",
                credential="boss",
                bootstrap=True,
                profile="blue",
                test=False,
            )
        self.assertEqual(len(self.log.read_text().splitlines()), 1)

    def test_errors_visible_in_state(self):
        env = {
            "onec_cluster.list": onec_cluster.list_,
            "onec_cluster.update": onec_cluster.update,
        }
        with patch.object(state, "__salt__", env):
            for explicit in (C, None):
                result = state.managed(
                    "label",
                    cluster=explicit,
                    settings={"name": "new"},
                    profile="unknown",
                )
                self.assertFalse(result["result"])
                self.assertIn("PROFILE_UNKNOWN", result["comment"])
        self.assertFalse(self.log.exists())

    def test_inventory_and_probe(self):
        self.fake('print("8.5.4.2072")')
        tools = onec.tools(profile="green")
        self.assertEqual(tools["rac"], str(self.root / "rac"))
        self.assertIsNone(tools["ibcmd"])
        self.assertFalse(self.log.exists())
        self.assertEqual(onec.version(profile="green"), "8.5.4.2072")
        with self.assertRaises(ValueError):
            onec.version(tool="ragent", profile="green")
        self.fake('print("unexpected diagnostics")')
        with self.assertRaisesRegex(RuntimeError, "VERSION_INVALID"):
            onec.version(profile="green")

    def test_version_discovery_does_not_run_tools(self):
        from saltext.onec.utils import discovery

        for name in ("8.3.9.9", "8.3.10.1", "other"):
            folder = self.root / name
            folder.mkdir()
            (folder / "rac").touch()
        found = discovery.scan([self.root], windows=False)
        self.assertEqual([x["version"] for x in found], ["8.3.10.1", "8.3.9.9"])
        win = self.root / "8.5.4.2072" / "bin"
        win.mkdir(parents=True)
        (win / "rac.exe").touch()
        self.assertEqual(
            discovery.scan([self.root], windows=True),
            [{"version": "8.5.4.2072", "bin_dir": str(win), "tools": ["rac"]}],
        )
        self.assertFalse(self.log.exists())
