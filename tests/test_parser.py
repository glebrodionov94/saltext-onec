import unittest
from unittest.mock import patch

import pytest

from saltext.onec.clients.rac import RacClient
from saltext.onec.modules import (
    onec_admin,
    onec_cluster,
    onec_infobase,
    onec_server,
    onec_session,
)

C = "abcdef01-1234-4321-8123-123456789abc"
S = "abcdef01-1234-4321-8123-123456789abd"


pytestmark = pytest.mark.usefixtures("private_minion")


class ParserTest(unittest.TestCase):
    def test_inventory_preserves_real_values(self):
        data = f'\ufeffcluster : {C.upper()}\rname : "Кластер: 01"\rport : 01541\r\r'
        with patch.object(RacClient, "run", return_value=data):
            self.assertEqual(
                onec_cluster.list_(),
                [{"cluster": C, "name": "Кластер: 01", "port": "01541"}],
            )

    def test_session_aliases_and_collision(self):
        data = f"session : {S.upper()}\r\nappID : 1CV8C\r\nsessionID : 0005\r\nuser-name : Иванов\r\n"
        with patch.object(RacClient, "run", return_value=data):
            self.assertEqual(
                onec_session.list_(C),
                [
                    {
                        "session": S,
                        "app_id": "1CV8C",
                        "session_id": "0005",
                        "user_name": "Иванов",
                    }
                ],
            )
        with (
            patch.object(RacClient, "run", return_value=data + "app-id : RAS\n"),
            self.assertRaisesRegex(ValueError, "RAC_PARSE"),
        ):
            onec_session.list_(C)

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
                patch.object(RacClient, "run", return_value=out) as run,
                self.assertRaisesRegex(ValueError, "RAC_PARSE"),
            ):
                onec_infobase.ensure("newdb", C, "localhost", "dbname", test=False)
            self.assertEqual(run.call_count, 1)

    def test_admin_requires_version_even_for_noop(self):
        for malformed in [
            "",
            "data-version : xyz",
            "data-version : abc\n\nname : boss\nauth : pwd\nread-only : no",
            "name : boss\nread-only : no\ndata-version : abc\n\ndata-version : abc",
        ]:
            with (
                patch.object(RacClient, "run", return_value=malformed) as run,
                self.assertRaisesRegex(ValueError, "RAC_PARSE"),
            ):
                onec_admin.remove("someone", scope="agent", test=False)
            self.assertEqual(run.call_count, 1)

    def test_info_cannot_use_summary_version(self):
        bad = f"server : {S}\nconnections-limit : 12\n\ndata-version : abc"
        with (
            patch.object(RacClient, "run", return_value=bad) as run,
            self.assertRaisesRegex(ValueError, "RAC_PARSE"),
        ):
            onec_server.update(C, S, {"connections_limit": 12}, test=False)
        self.assertEqual(run.call_count, 1)
