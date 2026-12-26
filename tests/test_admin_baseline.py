"""Baseline 8.3 administrative requests and 8.5 negotiated capabilities."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from saltext.onec.clients import admin, rac
from saltext.onec.utils.errors import InvocationError
from saltext.onec.utils.transport import (
    CommandError,
    SettingsError,
    VersionFlagUnsupported,
)

C = "11111111-1111-1111-1111-111111111111"
B = "8.3.27.1559"


def test_local_help_does_not_send_ras_or_credentials(monkeypatch):
    bound = SimpleNamespace(ras="fixture.invalid:2545")
    select = Mock(return_value=bound)
    run = Mock(return_value="help")
    monkeypatch.setattr(rac, "connection", select)
    monkeypatch.setattr(rac, "run", run)
    client = rac.RacClient({}, {})
    assert client.local_help("agent") == "help"
    run.assert_called_once_with(bound, "rac", ["help", "agent"])
    client.run(["--version"])
    select.assert_called_once()
    with pytest.raises(SettingsError):
        client.local_help("--agent-pwd=private")
    assert run.call_count == 2


def test_read_only_denial_is_not_an_unknown_outcome():
    from saltext.onec.utils.transport import _failure

    err = _failure("rac", "Аутентифицирован администратор с доступом только на чтение")
    assert isinstance(err, SettingsError) and str(err).startswith("RAC_ACCESS_DENIED:")


class Fake:
    def __init__(self):
        self.rows = {}
        self.calls = []
        self.writes = []
        self.build = [B, B]
        self.reads = 0
        self.hook = lambda: None
        self.error = VersionFlagUnsupported("RAC_VERSION_REQUIRED")
        self.ack = ""

    def credentials(self, ref):
        if ref not in ("boss", "peer"):
            raise SettingsError("no credential")
        return ref, "private-" + ref

    def auth(self, ref, scope):
        if not ref:
            return []
        user, pwd = self.credentials(ref)
        return [f"--{scope}-user={user}", f"--{scope}-pwd={pwd}"]

    def run(self, args):
        self.calls.append(args)
        if args == ["--version"]:
            return self.build[0]
        if args == ["agent", "version"]:
            return self.build[1]
        scope, admin_key, op, *opts = args
        assert admin_key == "admin" and scope in ("agent", "cluster")
        assert ("--cluster=" + C in opts) == (scope == "cluster")
        if "--get-data-version" in opts:
            raise self.error
        assert not any(a.startswith(("--data-version=", "--read-only=")) for a in opts)
        options = dict(x[2:].split("=", 1) for x in opts)
        if self.rows and options.get(scope + "-user") not in self.rows:
            raise CommandError("RAC_AUTH_" + scope.upper() + ": rejected")
        if op == "list":
            self.reads += 1
            self.hook()
            return "\n\n".join(
                "\n".join(k + " : " + v for k, v in row.items())
                for row in self.rows.values()
            )
        self.writes.append(op)
        if op == "register":
            if not self.rows:
                assert scope + "-user" not in options
            name = options["name"]
            self.rows[name] = {
                "name": name,
                "auth": options["auth"].replace(",", "|"),
                "os-user": options.get("os-user", ""),
                "descr": "",
            }
        else:
            assert op == "remove"
            del self.rows[options["name"]]
        if isinstance(self.ack, Exception):
            raise self.ack
        return self.ack


@pytest.fixture
def b83(monkeypatch):
    monkeypatch.setattr("sys.platform", "linux")
    c = Fake()
    c.rows["boss"] = dict(name="boss", auth="pwd", descr="", **{"os-user": ""})
    return c


@pytest.mark.parametrize("cluster", [None, C])
def test_plain_admin_cycle(b83, cluster):
    c = b83
    c.rows.clear()
    root = dict(name="boss", credential="boss", cluster=cluster, bootstrap=True)
    assert admin.admin_present(c, **root)["unversioned"] and not c.writes
    assert admin.admin_present(c, **root, test=False)["added"] == "boss"
    assert admin.admin_present(c, **root, test=False) == {}
    peer = dict(name="peer", credential="peer", cluster=cluster, auth="boss")
    assert admin.admin_present(c, **peer, test=False)["unversioned"]
    assert admin.admin_present(c, **peer, test=False) == {}
    assert (
        admin.admin_absent(c, "peer", cluster, auth="boss", test=False)["removed"]
        == "peer"
    )
    assert admin.admin_absent(c, "peer", cluster, auth="boss", test=False) == {}
    with pytest.raises(SettingsError):
        admin.admin_absent(c, "boss", cluster, auth="boss", test=False)
    assert c.writes == ["register", "register", "remove"] and list(c.rows) == ["boss"]


@pytest.mark.parametrize("dual", [True, False])
def test_real_os_method_syntax(b83, dual):
    opts = dict(auth="boss", os_user="localtest", test=False)
    if dual:
        opts["auth_methods"] = ["os", "pwd"]

    def run():
        return admin.admin_present(b83, "peer", "peer" if dual else None, **opts)

    assert run()["added"] == "peer" and run() == {}
    assert b83.rows["peer"]["auth"] == ("pwd|os" if dual else "os")
    assert b83.writes == ["register"]


@pytest.mark.parametrize("policy", ["strict", "read_only", False, None, "x"])
def test_plain_policy_blocks(b83, policy):
    with pytest.raises(
        VersionFlagUnsupported if policy == "strict" else InvocationError
    ):
        admin.admin_present(
            b83, "peer", "peer", auth="boss", test=False, write_policy=policy
        )
    assert not b83.writes


@pytest.mark.parametrize("i", [0, 1])
def test_unqualified_build(b83, i):
    b83.build[i] = "8.5.1.1423"
    with pytest.raises(SettingsError, match="ADMIN_BUILD"):
        admin.admin_present(b83, "peer", "peer", auth="boss", test=False)
    assert not b83.writes


@pytest.mark.parametrize("when", [2, 3])
@pytest.mark.parametrize("remove", [True, False])
def test_before_after_drift(b83, when, remove):
    if remove:
        b83.rows["peer"] = {**b83.rows["boss"], "name": "peer"}

    def mutate():
        if b83.reads == when:
            b83.rows["boss"]["descr"] = "private"

    b83.hook = mutate
    with pytest.raises(
        (SettingsError, CommandError), match="CONFLICT" if when == 2 else "UNCONFIRMED"
    ) as err:
        if remove:
            admin.admin_absent(b83, "peer", auth="boss", test=False)
        else:
            admin.admin_present(b83, "peer", "peer", auth="boss", test=False)
    assert len(b83.writes) == int(when == 3) and "private" not in str(err.value)


@pytest.mark.parametrize(
    "bad", ["read_only", "role", "caller", "extra", "nobody", "bad_auth", "mixed"]
)
def test_unsupported_scenarios(b83, bad):
    if bad == "role":
        b83.rows["boss"]["read-only"] = "yes"
    if bad == "extra":
        b83.rows["boss"]["future-role"] = "unknown"
    if bad == "nobody":
        b83.rows.clear()
    if bad == "bad_auth":
        b83.rows["boss"]["auth"] = "pwd|invalid"
    if bad == "mixed":
        b83.rows["boss"]["auth"] = "os"
        b83.rows["boss"]["os-user"] = "other"
    with pytest.raises(CommandError if bad == "caller" else SettingsError):
        admin.admin_present(
            b83,
            "peer",
            "peer",
            auth=None if bad == "caller" else "boss",
            read_only=bad == "read_only",
            test=False,
        )
    assert not b83.writes


@pytest.mark.parametrize("ack", [CommandError("RAC_TIMEOUT: private"), "unknown reply"])
def test_plain_error_not_success(b83, ack):
    b83.ack = ack
    with pytest.raises(CommandError, match="ADMIN_UNCONFIRMED") as exc:
        admin.admin_present(b83, "peer", "peer", auth="boss", test=False)
    assert "private" not in str(exc.value) and b83.writes == ["register"]


@pytest.mark.parametrize(
    "methods",
    [[], ["pwd", "pwd"], ["os", "bogus"], "pwd,os", ["pwd"], ["os"], [["pwd"]]],
)
def test_invalid_methods_rejected_before_io(b83, methods):
    with pytest.raises(SettingsError, match="ADMIN_METHOD"):
        admin.admin_present(
            b83,
            "peer",
            "peer",
            auth="boss",
            auth_methods=methods,
            os_user="localtest",
            test=False,
        )
    assert b83.calls == []


def test_do_not_conflate_case_sensitive_os_accounts(b83):
    b83.rows["peer"] = {
        "name": "peer",
        "auth": "os",
        "descr": "",
        "os-user": "Operator",
    }
    with pytest.raises(SettingsError, match="incompatible"):
        admin.admin_present(
            b83, "peer", None, auth="boss", os_user="operator", test=False
        )
    assert not b83.writes


@pytest.mark.parametrize(
    "extra",
    [
        {"scope": "cluster"},
        {"cluster": C},
        {"auth": "pwd|pwd"},
        {"auth": "pwd|bad"},
        {"read-only": "maybe"},
    ],
)
def test_reject_contradictory_authority_before_write(monkeypatch, extra):
    row = {"name": "boss", "auth": "pwd", "read-only": "no", **extra}
    monkeypatch.setattr(admin, "_snapshot", lambda *a, **kw: ([row], "a" * 64))
    client = Fake()
    with pytest.raises(SettingsError, match="ADMIN_SCHEMA"):
        admin.admin_present(client, "peer", "peer", auth="boss", test=False)
    assert not client.calls
