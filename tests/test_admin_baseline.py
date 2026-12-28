"""Versionless administrator requests and negotiated capabilities."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from saltext.onec.clients import admin, rac
from saltext.onec.utils.errors import InvocationError, PartialChangeError
from saltext.onec.utils.transport import (
    CommandError,
    SettingsError,
    VersionFlagUnsupported,
)

C = "11111111-1111-1111-1111-111111111111"
B = "8.3.27.1559"
WIN = "8.5.1.1423"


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
        if self.rows:
            assert options[scope + "-pwd"] == "private-" + options[scope + "-user"]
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
            if "pwd" in options["auth"].split(","):
                assert options["pwd"] == "private-" + name
            else:
                assert "pwd" not in options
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


@pytest.fixture(params=[("linux", B), ("win32", WIN)], ids=["linux", "windows"])
def plain(monkeypatch, request):
    platform, version = request.param
    monkeypatch.setattr("sys.platform", platform)
    c = Fake()
    c.build = [version, version]
    c.rows["boss"] = dict(name="boss", auth="pwd", descr="", **{"os-user": ""})
    return c


@pytest.mark.parametrize("cluster", [None, C])
def test_plain_admin_cycle(plain, cluster):
    c = plain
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
def test_real_os_method_syntax(plain, dual):
    opts = dict(auth="boss", os_user="localtest", test=False)
    if dual:
        opts["auth_methods"] = ["os", "pwd"]

    def run():
        return admin.admin_present(plain, "peer", "peer" if dual else None, **opts)

    assert run()["added"] == "peer" and run() == {}
    assert plain.rows["peer"]["auth"] == ("pwd|os" if dual else "os")
    assert plain.writes == ["register"]


@pytest.mark.parametrize("policy", ["strict", "read_only", False, None, "x"])
def test_plain_policy_blocks(plain, policy):
    with pytest.raises(
        VersionFlagUnsupported if policy == "strict" else InvocationError
    ):
        admin.admin_present(
            plain, "peer", "peer", auth="boss", test=False, write_policy=policy
        )
    assert not plain.writes


@pytest.mark.parametrize("i", [0, 1])
def test_unqualified_build(plain, i):
    plain.build[i] = WIN if plain.build[i] == B else B
    with pytest.raises(SettingsError, match="ADMIN_BUILD"):
        admin.admin_present(plain, "peer", "peer", auth="boss", test=False)
    assert not plain.writes


@pytest.mark.parametrize("probe", [["--version"], ["agent", "version"]])
def test_plain_build_error_propagates(plain, probe):
    run = plain.run

    def fail_probe(args):
        if args == probe:
            raise CommandError("RAC_TIMEOUT: version probe")
        return run(args)

    plain.run = fail_probe
    with pytest.raises(CommandError, match="RAC_TIMEOUT: version probe"):
        admin.admin_present(plain, "peer", "peer", auth="boss", test=False)
    assert not plain.writes


@pytest.mark.parametrize("remove", [True, False])
@pytest.mark.parametrize("other", ["opposite_platform", "8.5.1.1424"])
def test_wrong_platform_or_unlisted_build(plain, remove, other):
    if other == "opposite_platform":
        other = WIN if plain.build[0] == B else B
    plain.build = [other, other]
    with pytest.raises(SettingsError, match="ADMIN_BUILD"):
        if remove:
            plain.rows["peer"] = {**plain.rows["boss"], "name": "peer"}
            admin.admin_absent(plain, "peer", auth="boss", test=False)
        else:
            admin.admin_present(plain, "peer", "peer", auth="boss", test=False)
    assert not plain.writes


@pytest.mark.parametrize("cluster", [None, C])
def test_plain_password_must_be_confirmed(plain, cluster):
    scope = "agent" if cluster is None else "cluster"

    def reject_login():
        if f"--{scope}-user=peer" in plain.calls[-1]:
            raise CommandError(f"RAC_AUTH_{scope.upper()}: rejected")

    plain.hook = reject_login
    with pytest.raises(PartialChangeError, match="ADMIN_UNCONFIRMED.*password") as exc:
        admin.admin_present(plain, "peer", "peer", cluster, auth="boss", test=False)
    assert plain.writes == ["register"]
    assert exc.value.changes == {"scope": scope, "added": "peer", "unversioned": True}
    assert "private" not in str(exc.value) + str(exc.value.changes)


@pytest.mark.parametrize(
    "error",
    [
        SettingsError("RAC_ACCESS_DENIED: private"),
        CommandError("RAC_AUTH_AGENT: private"),
    ],
)
def test_plain_refusal_never_reconciles(plain, error):
    plain.ack = error
    with pytest.raises(type(error), match="^" + str(error).partition(":")[0]) as exc:
        admin.admin_present(plain, "peer", "peer", auth="boss", test=False)
    assert "private" not in str(exc.value)
    assert not isinstance(exc.value, PartialChangeError)
    assert plain.writes == ["register"] and plain.calls[-1][2] == "register"


def test_plain_uncertain_bootstrap_does_not_send_future_login(plain):
    plain.rows.clear()
    plain.ack = CommandError("RAC_TIMEOUT: private")
    with pytest.raises(CommandError, match="ADMIN_UNCONFIRMED"):
        admin.admin_present(plain, "boss", "boss", bootstrap=True, test=False)
    assert plain.writes == ["register"]
    assert plain.calls[-1][:3] == ["agent", "admin", "register"]


def test_plain_read_only_role_not_supported(plain):
    with pytest.raises(SettingsError, match="RAC_UNSUPPORTED: read-only"):
        admin.admin_present(
            plain, "peer", "peer", auth="boss", read_only=True, test=False
        )
    assert not plain.writes


@pytest.mark.parametrize("when", [2, 3])
@pytest.mark.parametrize("remove", [True, False])
def test_before_after_drift(plain, when, remove):
    if remove:
        plain.rows["peer"] = {**plain.rows["boss"], "name": "peer"}

    def mutate():
        if plain.reads == when:
            plain.rows["boss"]["descr"] = "private"

    plain.hook = mutate
    with pytest.raises(
        (SettingsError, CommandError), match="CONFLICT" if when == 2 else "UNCONFIRMED"
    ) as err:
        if remove:
            admin.admin_absent(plain, "peer", auth="boss", test=False)
        else:
            admin.admin_present(plain, "peer", "peer", auth="boss", test=False)
    assert len(plain.writes) == int(when == 3) and "private" not in str(err.value)


@pytest.mark.parametrize(
    "bad", ["role", "caller", "extra", "nobody", "bad_auth", "mixed"]
)
def test_unsupported_scenarios(plain, bad):
    if bad == "role":
        plain.rows["boss"]["read-only"] = "yes"
    if bad == "extra":
        plain.rows["boss"]["future-role"] = "unknown"
    if bad == "nobody":
        plain.rows.clear()
    if bad == "bad_auth":
        plain.rows["boss"]["auth"] = "pwd|invalid"
    if bad == "mixed":
        plain.rows["boss"]["auth"] = "os"
        plain.rows["boss"]["os-user"] = "other"
    with pytest.raises(CommandError if bad == "caller" else SettingsError):
        admin.admin_present(
            plain,
            "peer",
            "peer",
            auth=None if bad == "caller" else "boss",
            test=False,
        )
    assert not plain.writes


@pytest.mark.parametrize("ack", [CommandError("RAC_TIMEOUT: private"), "unknown reply"])
def test_plain_error_not_success(plain, ack):
    plain.ack = ack
    with pytest.raises(CommandError, match="ADMIN_UNCONFIRMED") as exc:
        admin.admin_present(plain, "peer", "peer", auth="boss", test=False)
    assert "private" not in str(exc.value) and plain.writes == ["register"]


@pytest.mark.parametrize(
    "methods",
    [[], ["pwd", "pwd"], ["os", "bogus"], "pwd,os", ["pwd"], ["os"], [["pwd"]]],
)
def test_invalid_methods_rejected_before_io(plain, methods):
    with pytest.raises(InvocationError, match="ADMIN_METHOD"):
        admin.admin_present(
            plain,
            "peer",
            "peer",
            auth="boss",
            auth_methods=methods,
            os_user="localtest",
            test=False,
        )
    assert plain.calls == []


def test_do_not_conflate_case_sensitive_os_accounts(plain):
    plain.rows["peer"] = {
        "name": "peer",
        "auth": "os",
        "descr": "",
        "os-user": "Operator",
    }
    with pytest.raises(SettingsError, match="incompatible"):
        admin.admin_present(
            plain, "peer", None, auth="boss", os_user="operator", test=False
        )
    assert not plain.writes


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
