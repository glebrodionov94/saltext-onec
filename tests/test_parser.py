import unittest
from unittest.mock import patch

import pytest

from saltext.onec.modules import onec
from saltext.onec.modules import onec_rac as rac

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"


pytestmark = pytest.mark.usefixtures("private_minion")


class ParserTest(unittest.TestCase):
    def test_inventory_preserves_real_values(self):
        data = f'\ufeffcluster : {C.upper()}\rname : "Кластер: 01"\rport : 01541\r\r'
        with patch.object(onec, "_rac", return_value=data):
            self.assertEqual(
                onec.clusters(),
                [{"cluster": C, "name": "Кластер: 01", "port": "01541"}],
            )

    def test_session_aliases_and_collision(self):
        data = f"session : {S.upper()}\r\nappID : 1CV8C\r\nsessionID : 0005\r\nuser-name : Иванов\r\n"
        with patch.object(rac, "_run", return_value=data):
            self.assertEqual(
                rac.sessions(C),
                [
                    {
                        "session": S,
                        "app-id": "1CV8C",
                        "session-id": "0005",
                        "user-name": "Иванов",
                    }
                ],
            )
        with (
            patch.object(rac, "_run", return_value=data + "app-id : RAS\n"),
            self.assertRaisesRegex(ValueError, "RAC_PARSE"),
        ):
            rac.sessions(C)

    def test_incomplete_or_duplicate_record_never_triggers_create(self):
        for out in [
            f"infobase : {S}\nname : A\nname : B",
            f"infobase : {S}\nname : A\n\ninfobase : {C}\nname : a",
            f"infobase : {S}\nname : A\nbroken line",
            f'infobase : {S}\nname : "unfinished',
            f"infobase : {S}\nname : A\nbad key : x",
            f"infobase : {S}\nname : A\x00",
            f"infobase : {S}\nname : A\n\ninfobase : {S.upper()}\nname : B",
        ]:
            with (
                self.subTest(out=out),
                patch.object(rac, "_run", return_value=out) as run,
                self.assertRaisesRegex(ValueError, "RAC_PARSE"),
            ):
                rac.infobase_present("newdb", C, "localhost", "dbname", test=False)
            self.assertEqual(run.call_count, 1)

    def test_admin_requires_version_even_for_noop(self):
        for malformed in [
            "",
            "data-version : xyz",
            "data-version : abc\n\nname : boss\nauth : pwd\nread-only : no",
            "name : boss\nread-only : no\ndata-version : abc\n\ndata-version : abc",
        ]:
            with (
                patch.object(rac, "_run", return_value=malformed) as run,
                self.assertRaisesRegex(ValueError, "RAC_PARSE"),
            ):
                rac.admin_absent("someone", test=False)
            self.assertEqual(run.call_count, 1)

    def test_info_cannot_use_summary_version(self):
        bad = f"server : {S}\nconnections-limit : 12\n\ndata-version : abc"
        with (
            patch.object(rac, "_run", return_value=bad) as run,
            self.assertRaisesRegex(ValueError, "RAC_PARSE"),
        ):
            rac.server_managed(C, S, {"connections-limit": 12}, test=False)
        self.assertEqual(run.call_count, 1)
