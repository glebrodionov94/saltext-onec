import tempfile
import unittest
from pathlib import Path
from unittest.mock import ANY, call, patch

from saltext.onec.clients import rac
from saltext.onec.modules import onec_cluster, onec_ibcmd
from saltext.onec.states import onec_cluster as state
from saltext.onec.utils import transport

ID = "abcdef01-1234-4321-8123-123456789abc"


def listing(name):
    return f'cluster : {ID}\r\nname : "{name}"\r\nhost : srv\r\nport : 1541\r\n'


def detail(name):
    return listing(name) + "data-version : abc\r\n"


INFO = ["cluster", "info", "--cluster=" + ID, "--get-data-version", "localhost:1545"]
UPDATE = [
    "cluster",
    "update",
    "--cluster=" + ID,
    "--data-version=abc",
    "--name=new",
    "localhost:1545",
]


class TestOnec(unittest.TestCase):
    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.opts = {"cachedir": cache.name, "onec": {"bin_dir": cache.name}}
        for module in (onec_cluster, onec_ibcmd):
            settings = patch.object(module, "__opts__", self.opts)
            settings.start()
            self.addCleanup(settings.stop)

    def test_inventory(self):
        with patch.object(rac, "run", return_value=listing("База: 01")) as call:
            self.assertEqual(
                onec_cluster.list_(),
                [{"cluster": ID, "name": "База: 01", "host": "srv", "port": "1541"}],
            )
            call.assert_called_once_with(
                ANY, "rac", ["cluster", "list", "localhost:1545"]
            )
        for bad in [
            listing("a") * 2,
            "error",
            "cluster : bad",
            listing("a") + "name : b",
        ]:
            with (
                patch.object(rac, "run", return_value=bad),
                self.assertRaisesRegex(transport.SettingsError, "RAC_PARSE"),
            ):
                onec_cluster.list_()

    def test_reconcile(self):
        env = {"onec_cluster.update": onec_cluster.update}
        for dry, outputs, result in [
            (True, [detail("old")], None),
            (False, [detail("old"), "", detail("new")], True),
            (False, [detail("new")], True),
            (False, [detail("old"), "", detail("old")], False),
            (False, [""], False),
            (False, [listing("old")], False),
        ]:
            with (
                self.subTest(dry=dry, outputs=outputs),
                patch.object(state, "__salt__", env),
                patch.object(state, "__opts__", dict(self.opts, test=dry)),
                patch.object(rac, "run", side_effect=outputs) as run,
            ):
                ret = state.managed("label", cluster=ID, settings={"name": "new"})
                self.assertIs(ret["result"], result, ret)
                commands = [INFO, UPDATE, INFO] if len(outputs) == 3 else [INFO]
                self.assertEqual(
                    run.call_args_list, [call(ANY, "rac", args) for args in commands]
                )
                if dry or (len(outputs) == 3 and result):
                    self.assertEqual(
                        ret["changes"], {"name": {"old": "old", "new": "new"}}
                    )
                else:
                    self.assertEqual(ret["changes"], {})

    def test_dump(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "База 01"
            db.mkdir()

            (db / "1Cv8.1CD").write_bytes(b"source")
            target = Path(tmp) / "copy.dt"

            def dump(conn, tool, args):
                self.assertEqual(tool, "ibcmd")
                self.assertEqual(args[:2], ["infobase", "dump"])
                private = Path(args[3].removeprefix("--db-path=")) / "1Cv8.1CD"
                self.assertFalse(private.samefile(db / "1Cv8.1CD"))
                self.assertEqual(private.read_bytes(), b"source")
                Path(args[-1]).write_bytes(b"test fixture")

            with (
                patch.object(transport, "run", return_value=""),
                self.assertRaisesRegex(transport.CommandError, "IBCMD_"),
            ):
                onec_ibcmd.dump_file(str(db), str(target))
            self.assertFalse(target.exists())
            with patch.object(transport, "run", side_effect=dump) as call:
                onec_ibcmd.dump_file(str(db), str(target))
                with self.assertRaisesRegex(transport.SettingsError, "IBCMD_EXISTS"):
                    onec_ibcmd.dump_file(str(db), str(target))
                self.assertEqual(call.call_count, 1)
                self.assertEqual(target.read_bytes(), b"test fixture")

    def test_update_does_not_repeat_timeout(self):
        for actual in ("new", "old"):
            with (
                self.subTest(actual=actual),
                patch.object(
                    rac,
                    "run",
                    side_effect=[
                        detail("old"),
                        transport.CommandError("RAC_TIMEOUT"),
                        detail(actual),
                    ],
                ) as run,
            ):
                if actual == "new":
                    result = onec_cluster.update(
                        ID, settings={"name": "new"}, test=False
                    )
                    self.assertEqual(result["name"], {"old": "old", "new": "new"})
                else:
                    with self.assertRaisesRegex(
                        transport.CommandError, "Update not confirmed"
                    ):
                        onec_cluster.update(ID, settings={"name": "new"}, test=False)
                self.assertEqual(
                    run.call_args_list,
                    [call(ANY, "rac", args) for args in (INFO, UPDATE, INFO)],
                )

    def test_invalid_update_never_runs_rac(self):
        with patch.object(rac, "run") as run:
            for settings in (
                None,
                {},
                {"unknown": 1},
                *(
                    {"name": name}
                    for name in (None, False, "", " spaced", 'bad"name', "bad\nname")
                ),
            ):
                with (
                    self.subTest(settings=settings),
                    self.assertRaises(transport.InvocationError),
                ):
                    onec_cluster.update(ID, settings=settings, test=False)
            run.assert_not_called()
