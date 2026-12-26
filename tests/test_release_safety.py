from pathlib import Path
from unittest.mock import patch

import pytest

from saltext.onec.clients import ibcmd
from saltext.onec.clients.rac import RacClient
from saltext.onec.modules import onec_session as session
from saltext.onec.utils import transport as t

pytestmark = pytest.mark.usefixtures("private_minion")
C = "10000000-0000-4000-8000-000000000001"
S = "20000000-0000-4000-8000-000000000002"
IB = "30000000-0000-4000-8000-000000000003"
ROW = f"session : {S}\ninfobase : {IB}\napp-id : 1CV8C\nsession-id : 003\nuser-name : Иван\nhost : cli\nstarted-at : start\n"


def test_exact_session_filters():
    with patch.object(RacClient, "run", return_value=ROW):
        assert (
            session.list_(C, user_name="Иван", host="cli", app_id="1CV8C")[0][
                "session_id"
            ]
            == "003"
        )
        assert not session.list_(C, user_name="Ив")
        assert not session.list_(C, host="other")
        assert not session.list_(C, app_id="Designer")
        assert session.info(C, S)["session"] == S
        with pytest.raises(t.SettingsError):
            session.info(C, IB)


@pytest.mark.parametrize(
    "bad",
    [
        ROW.replace(IB, C),
        ROW.replace("003", "004"),
        ROW.replace("1CV8C", "RAS"),
        ROW.replace("Иван", "different"),
        ROW.replace("cli", "other"),
        ROW.replace("start", "other"),
        "",
    ],
)
def test_termination_rechecks_identity(bad):
    with (
        patch.object(RacClient, "run", side_effect=[ROW, bad, ""]) as mock,
        pytest.raises(t.SettingsError),
    ):
        session.terminate(C, S, S, infobase=IB)
    assert all("terminate" not in c.args[0] for c in mock.call_args_list)


def test_terminate_scoped_with_message():
    with patch.object(RacClient, "run", side_effect=[ROW, ROW, "", ""]) as mock:
        assert session.terminate(C, S, S, infobase=IB, error_message="Обслуживание")
        assert "--error-message=Обслуживание" in mock.call_args_list[2].args[0]
        assert mock.call_count == 4


@pytest.mark.parametrize("kind", ["replace", "overwrite", "remove"])
def test_reject_swapped_source(tmp_path, kind):
    dt = tmp_path / "backup.dt"
    dt.write_bytes(b"old")
    out = tmp_path / "new"

    def fake(conn, tool, args):
        if kind == "replace":
            dt.rename(tmp_path / "moved.dt")
            dt.write_bytes(b"new")
        elif kind == "overwrite":
            dt.write_bytes(b"changed")
        else:
            dt.unlink()
        (Path(args[3].split("=", 1)[1]) / "1Cv8.1CD").write_bytes(b"partial")

    with (
        patch.object(t, "run", fake),
        pytest.raises(t.CommandError, match="IBCMD_SOURCE"),
    ):
        ibcmd.restore_file(None, str(dt), str(out))
    assert not out.exists()


@pytest.mark.parametrize("reason", ["1Cv8.1CL", "1Cv8.lck", "1Cv8.1CD.cdn"])
def test_refuse_visible_lock(tmp_path, reason):
    db = tmp_path / "db"
    db.mkdir()
    (db / "1Cv8.1CD").write_bytes(b"db")
    (db / reason).touch()
    with (
        patch.object(t, "run", side_effect=AssertionError("unexpected command")),
        pytest.raises(t.SettingsError, match="IBCMD_BUSY"),
    ):
        ibcmd.dump_file(None, str(db), str(tmp_path / "new.dt"))
