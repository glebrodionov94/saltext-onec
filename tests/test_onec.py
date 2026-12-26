import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ID = "abcdef01-1234-4321-8123-123456789abc"


def listing(name):
    return f'cluster : {ID}\r\nname : "{name}"\r\nhost : srv\r\nport : 1541\r\n'


class TestOnec(unittest.TestCase):
    def setUp(self):
        from saltext.onec.modules import onec as api

        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        settings = patch.object(
            api,
            "__opts__",
            {"cachedir": cache.name, "onec": {"bin_dir": str(Path.cwd())}},
        )
        settings.start()
        self.addCleanup(settings.stop)

    def test_inventory(self):
        from saltext.onec.modules import onec as api

        with patch.object(api, "_run", return_value=listing("База: 01")) as call:
            self.assertEqual(
                api.clusters(),
                [{"cluster": ID, "name": "База: 01", "host": "srv", "port": "1541"}],
            )
            call.assert_called_once_with(
                "rac", ["cluster", "list", "localhost:1545"], profile=None
            )
        for bad in [
            listing("a") * 2,
            "error",
            "cluster : bad",
            listing("a") + "name : b",
        ]:
            with (
                patch.object(api, "_run", return_value=bad),
                self.assertRaises(ValueError),
            ):
                api.clusters()

    def test_reconcile(self):
        from saltext.onec.modules import onec as api
        from saltext.onec.states import onec as state

        state.__salt__ = {"onec.rename_cluster": api.rename_cluster}
        for dry, outputs, result in [
            (True, [listing("old")], None),
            (False, [listing("old"), "", listing("new")], True),
            (False, [listing("new")], True),
            (False, [listing("old"), "", listing("old")], False),
            (False, [""], False),
        ]:
            state.__opts__ = {"test": dry, "cachedir": api.__opts__["cachedir"]}
            with patch.object(api, "_run", side_effect=outputs) as call:
                ret = state.cluster_named("new", ID)
                self.assertIs(ret["result"], result)
                self.assertEqual(call.call_count, len(outputs))
                if len(outputs) == 3:
                    self.assertEqual(
                        call.call_args_list[1].args[1],
                        [
                            "cluster",
                            "update",
                            "--cluster=" + ID,
                            "--name=new",
                            "localhost:1545",
                        ],
                    )
                elif not dry:
                    self.assertEqual(ret["changes"], {})
                else:
                    self.assertEqual(
                        ret["changes"]["name"], {"old": "old", "new": "new"}
                    )

    def test_dump(self):
        from saltext.onec.modules import onec as api

        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "База 01"
            db.mkdir()
            from saltext.onec.utils import transport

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
                self.assertRaises(RuntimeError),
            ):
                api.dump_file(str(db), str(target))
            self.assertFalse(target.exists())
            with patch.object(transport, "run", side_effect=dump) as call:
                api.dump_file(str(db), str(target))
                with self.assertRaises(FileExistsError):
                    api.dump_file(str(db), str(target))
                self.assertEqual(call.call_count, 1)
                self.assertEqual(target.read_bytes(), b"test fixture")

    def test_legacy_rename_does_not_repeat_timeout(self):
        from saltext.onec.modules import onec as api
        from saltext.onec.utils.transport import CommandError

        with patch.object(
            api,
            "_run",
            side_effect=[listing("old"), CommandError("timeout"), listing("new")],
        ) as call:
            result = api.rename_cluster(ID, "new", test=False)
            self.assertTrue(result["reconciled_after_error"])
            self.assertEqual(call.call_count, 3)
