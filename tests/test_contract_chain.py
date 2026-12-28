"""Read settings through execution and converge via Salt target discovery."""

from copy import deepcopy

import pytest

from saltext.onec.clients import rac
from saltext.onec.modules import onec_cluster, onec_server
from saltext.onec.states import onec_server as servers
from saltext.onec.utils.errors import CommandError

C = "12345678-1234-4234-8234-123456789abc"
S = "22345678-1234-4234-8234-123456789abc"


@pytest.mark.parametrize("lost", [True, False])
def test_chain(private_minion, monkeypatch, lost):
    writes = []

    def run(self, args):
        if args[:2] == ["cluster", "list"]:
            return f"cluster : {C}\nname : demo\n"
        assert "--cluster=" + C in args
        base = f"server : {S}\ncluster : {C}\nagent-host : single\nagent-port : 1540\n"
        if args[:2] == ["server", "list"]:
            return base
        assert "--server=" + S in args
        if args[:2] == ["server", "info"]:
            return (
                base
                + f"connections-limit : {18 if writes else 12}\ndata-version : {'def' if writes else 'abc'}\n"
            )
        assert args[:2] == ["server", "update"]
        assert "--connections-limit=18" in args and "--data-version=abc" in args
        writes.append(1)
        if lost:
            raise CommandError("RAC_TIMEOUT: PRIVATE")
        return ""

    monkeypatch.setattr(rac.RacClient, "run", run)
    monkeypatch.setattr(
        servers,
        "__salt__",
        {
            "onec_cluster.list": onec_cluster.list_,
            "onec_server.list": onec_server.list_,
            "onec_server.update": onec_server.update,
        },
    )

    def call(test, settings):
        monkeypatch.setitem(servers.__opts__, "test", test)
        before = deepcopy(settings)
        ret = servers.managed(
            "limits", agent_host="SINGLE", agent_port=1540, settings=settings
        )
        assert before == settings and "PRIVATE" not in str(ret)
        return ret

    current = onec_server.info(C, S)["settings"]
    assert current == {"connections_limit": 12}
    assert call(True, current)["result"] is True
    desired = {"connections_limit": 18}
    plan = call(True, desired)
    assert plan["result"] is None and not writes
    applied = call(False, desired)
    assert (
        applied["result"] is True
        and applied["changes"]["connections_limit"]
        == plan["changes"]["connections_limit"]
    )
    assert applied["changes"].get("reconciled_after_error", False) is lost
    assert onec_server.info(C, S)["settings"] == desired
    for test in (False, True):
        result = call(test, desired)
        assert result["result"] is True and result["changes"] == {}
    assert writes == [1]
