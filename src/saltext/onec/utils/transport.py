"""Local 1C binaries and explicit, isolated RAS endpoint profiles."""

import math
import os
import re
import signal
import subprocess
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

try:
    from salt.exceptions import CommandExecutionError as _SaltError
except ModuleNotFoundError as exc:
    if exc.name != "salt":
        raise

    class _SaltError(Exception):
        """Permit pure unit tests in an environment without Salt."""


class SettingsError(_SaltError, ValueError):
    """Only use static diagnostic messages; never expose argument values."""


class VersionConflict(SettingsError):
    """Explicit RAC precondition refusal, not an ambiguous transport failure."""


class CommandError(_SaltError, RuntimeError):
    """Safe CLI diagnostic."""


@dataclass(frozen=True)
class Connection:
    directory: Path
    ras: str
    timeout: float
    encoding: str
    limit: int

    def binary(self, tool):
        if tool not in ("rac", "ras", "ibcmd", "ragent", "rphost", "rmngr"):
            raise SettingsError("TOOL_INVALID: unsupported 1C tool")
        return self.directory / (tool + (".exe" if os.name == "nt" else ""))


def _named(cfg, profile):
    profiles = cfg.get("profiles")
    if (
        set(cfg) - {"profiles", "default_profile"}
        or not isinstance(profiles, Mapping)
        or not profiles
    ):
        raise SettingsError(
            "PROFILE_INVALID: use named profiles or flat settings, not both"
        )
    if any(
        not isinstance(key, str) or not re.fullmatch("[a-zA-Z0-9_.-]+", key)
        for key in profiles
    ):
        raise SettingsError(
            "PROFILE_INVALID: use nonempty alphanumeric names with dot, dash or underscore"
        )
    if "default_profile" in cfg:
        default = cfg["default_profile"]
        if not isinstance(default, str) or default not in profiles:
            raise SettingsError("PROFILE_INVALID: unknown default_profile")
        if profile is None:
            profile = default
    if profile is None:
        if len(profiles) != 1:
            raise SettingsError(
                "PROFILE_AMBIGUOUS: specify profile or configure default_profile"
            )
        profile = next(iter(profiles))
    if not isinstance(profile, str) or profile not in profiles:
        raise SettingsError("PROFILE_UNKNOWN: no such profile")
    entry = profiles[profile]
    if not isinstance(entry, Mapping) or not {"bin_dir", "ras"} <= entry.keys():
        raise SettingsError("PROFILE_INVALID: explicit bin_dir and ras required")
    return entry


def windows_encoding(codepage):
    try:
        return {65001: "utf-8-sig", 866: "cp866", 1251: "cp1251"}[codepage]
    except KeyError:
        raise SettingsError(
            "CONNECTION_ENCODING: specify encoding for this Windows code page"
        ) from None


def _default_encoding():
    if os.name != "nt":
        return "utf-8-sig"
    import ctypes

    try:
        kernel = ctypes.windll.kernel32
        codepage = kernel.GetConsoleOutputCP() or kernel.GetOEMCP()
    except (OSError, AttributeError):
        raise SettingsError(
            "CONNECTION_ENCODING: specify encoding explicitly"
        ) from None
    return windows_encoding(codepage)


class _Selection:
    """Private call-local handle. Resolve only on first use, inside the writer lock."""

    def __init__(self, inline):
        self.inline = inline
        self.resolved = None
        self.tool = None

    def get(self, opts, tool):
        if self.resolved is None:
            if self.inline is None and "onec" in opts:
                self.resolved = _configured(opts["onec"], None)
            else:
                self.resolved = _discover(self.inline or {}, tool)
            self.tool = tool
        if tool != self.tool:
            raise SettingsError("CONNECTION_CONFLICT: different tools in one operation")
        return self.resolved


def bind(opts, profile, connection):
    """Carry a single selection through internal Salt calls via the profile slot."""
    if connection is None:
        if profile is not None or "onec" in opts:
            return profile
        return _Selection(None)
    if profile is not None:
        raise SettingsError("CONNECTION_CONFLICT: use either connection or profile")
    if not isinstance(connection, Mapping):
        raise SettingsError("CONNECTION_INVALID: expected mapping")
    cfg = dict(connection)
    if set(cfg) - {
        "bin_dir",
        "platform_version",
        "ras",
        "encoding",
        "timeout",
        "max_output_bytes",
    }:
        raise SettingsError("CONNECTION_INVALID: unsupported key")
    if "platform_version" in cfg and "bin_dir" in cfg:
        raise SettingsError(
            "CONNECTION_CONFLICT: use either platform_version or bin_dir"
        )
    for key in ("bin_dir", "platform_version"):
        if key in cfg and (not isinstance(cfg[key], str) or not cfg[key]):
            raise SettingsError("CONNECTION_INVALID: nonempty selector required")
    return _Selection(cfg)


def _discover(settings, tool):
    from . import discovery

    cfg = dict(settings)
    version = cfg.pop("platform_version", None)
    directory = cfg.pop("bin_dir", None)
    if "encoding" not in cfg:
        cfg["encoding"] = _default_encoding()
    cfg["bin_dir"] = str(
        discovery.select(tool, platform_version=version, bin_dir=directory)
    )
    return _configured(cfg, None)


def connection(opts, profile=None, *, tool="rac"):
    if isinstance(profile, _Selection):
        return profile.get(opts, tool)
    if profile is None and "onec" not in opts:
        return _discover({}, tool)
    return _configured(opts.get("onec", {}), profile)


def _configured(cfg, profile):
    if not isinstance(cfg, Mapping):
        raise SettingsError("PROFILE_INVALID: expected mapping")
    if "profiles" in cfg or "default_profile" in cfg:
        cfg = _named(cfg, profile)
    elif profile is not None:
        raise SettingsError("PROFILE_UNKNOWN: no profiles configured")
    if set(cfg) - {"bin_dir", "ras", "timeout", "encoding", "max_output_bytes"}:
        raise SettingsError("PROFILE_INVALID: unsupported key")
    timeout = cfg.get("timeout", 60)
    if (
        type(timeout) not in (int, float)
        or not 0 < timeout <= 86400
        or not math.isfinite(timeout)
    ):
        raise SettingsError(
            "PROFILE_INVALID: timeout must be positive and at most 86400s"
        )
    enc = cfg.get("encoding", "utf-8-sig")
    if enc not in ("cp1251", "cp866", "utf-8", "utf-8-sig"):
        raise SettingsError("PROFILE_INVALID: unsupported encoding")
    path = cfg.get("bin_dir", "")
    if (
        not isinstance(path, str)
        or not path.isprintable()
        or not Path(path).is_absolute()
        or ".." in Path(path).parts
        or (Path(path).drive and not re.fullmatch("[a-zA-Z]:", Path(path).drive))
    ):
        raise SettingsError("PROFILE_INVALID: absolute local bin_dir required")
    ras = cfg.get("ras", "localhost:1545")
    if (
        not isinstance(ras, str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*:[0-9]{1,5}", ras)
        or not 1 <= int(ras.split(":")[1]) <= 65535
    ):
        raise SettingsError("PROFILE_INVALID: expected RAS host:port")
    limit = cfg.get("max_output_bytes", 8 * 1024 * 1024)
    if type(limit) is not int or not 1024 <= limit <= 64 * 1024 * 1024:
        raise SettingsError(
            "PROFILE_INVALID: max_output_bytes outside [1024, 67108864]"
        )
    return Connection(Path(path), ras, timeout, enc, limit)


class ExportDirectoryRequired(CommandError):
    """The platform appended the inventory filename to the requested --out."""


class VersionFlagUnsupported(CommandError):
    """The local CLI did not recognize the read-only version switch."""


def _failure(tool, text):
    if (
        tool == "ibcmd"
        and "license != nullptr" in text
        and "managementServerImpl.cpp" in text
    ):
        return CommandError(
            "IBCMD_LICENSE_CONTEXT: platform reported invalid license state; check access to licensing and platform build"
        )
    if tool == "ibcmd" and (
        r"\ConfigDumpInfo.xml\ConfigDumpInfo.xml'. 3(0x00000003)" in text
        or "/ConfigDumpInfo.xml/ConfigDumpInfo.xml'. 2(0x00000002):" in text
    ):
        return ExportDirectoryRequired(
            "IBCMD_DIRECTORY_REQUIRED: expected an export directory"
        )
    if tool != "rac":
        return CommandError(f"{tool.upper()}_FAILED: non-zero exit status")
    lower = text.casefold()
    if lower.strip() in (
        "ошибка разбора параметра: --get-data-version",
        "unknown option: --get-data-version",
    ):
        return VersionFlagUnsupported(
            "RAC_VERSION_REQUIRED: RAC lacks --get-data-version; versioned operation blocked"
        )
    if any(
        fragment in lower
        for fragment in (
            "данные были изменены или удалены другим пользователем",
            "data has been modified or deleted by another user",
            "data was changed or deleted by another user",
        )
    ):
        return VersionConflict(
            "RAC_VERSION_CONFLICT: RAC rejected a stale update; review current state before retrying"
        )
    signatures = [
        (
            "RAC_ACCESS_DENIED",
            (
                "access denied",
                "permission denied",
                "недостаточно прав",
                "аутентифицирован администратор с доступом только на чтение",
                "отказано в доступе",
            ),
        ),
        (
            "RAC_LICENSE_REQUIRED",
            ("лицензий на платформу уровня корп", "corp level license", "corp license"),
        ),
        (
            "RAC_CONFLICT",
            ("уже зарегистрирован в кластере", "already registered in the cluster"),
        ),
        (
            "RAC_AUTH_AGENT",
            (
                "администратор центрального сервера не аутентифицирован",
                "central server administrator is not authenticated",
                "agent administrator is not authenticated",
            ),
        ),
        (
            "RAC_AUTH_CLUSTER",
            (
                "администратор кластера не аутентифицирован",
                "cluster administrator is not authenticated",
            ),
        ),
        (
            "RAC_AUTH",
            (
                "неверный пароль",
                "authentication failed",
                "not authenticated",
                "ошибка аутентификации",
            ),
        ),
        (
            "RAC_UNSUPPORTED",
            (
                "ошибка разбора параметра",
                "unknown option",
                "unknown command",
                "неизвестный параметр",
            ),
        ),
        ("RAC_SERVICE_CONNECTION", ("служебное соединение не может быть удалено",)),
        (
            "RAS_UNAVAILABLE",
            (
                "connection refused",
                "ошибка соединения с сервером",
                "невозможно установить соединение",
                "connection timed out",
            ),
        ),
        ("RAC_NOT_FOUND", ("не найден", "not found", "does not exist")),
        ("RAC_CONFLICT", ("уже существует", "already exists", "in use", "занят")),
    ]
    for code, patterns in signatures:
        if any(s in lower for s in patterns):
            if code == "RAC_ACCESS_DENIED":
                return SettingsError(code + ": RAC refused access; check permissions")
            return CommandError(code + ": RAC rejected the request")
    return CommandError("RAC_FAILED: unclassified non-zero exit status")


def _capture(argv, conn, tag):
    # Drain both pipes concurrently. Never include a command line or raw output in errors.
    proc = subprocess.Popen(
        argv,
        shell=False,
        start_new_session=os.name == "posix",
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    buffers = [bytearray(), bytearray()]
    failures = []

    def drain(stream, buf):
        try:
            with stream:
                while chunk := stream.read1(65536):
                    if len(buf) + len(chunk) > conn.limit:
                        failures.append("OUTPUT_LIMIT")
                        return
                    buf.extend(chunk)
        except OSError:
            failures.append("IO")

    tasks = [
        threading.Thread(target=drain, args=(pipe, buf), daemon=True)
        for pipe, buf in zip((proc.stdout, proc.stderr), buffers)
    ]
    end = time.monotonic() + conn.timeout
    try:
        for task in tasks:
            task.start()
        # Do not reap the leader before both readers finish: a child may still
        # hold a pipe and we must not signal a recycled process group number.
        while any(task.is_alive() for task in tasks):
            if failures:
                break
            left = end - time.monotonic()
            if left <= 0:
                raise CommandError(tag + "_TIMEOUT: stream did not close")
            for task in tasks:
                task.join(min(left, 0.025))
        if failures:
            raise CommandError(tag + "_" + failures[0] + ": incomplete command output")
        proc.wait(timeout=max(0, end - time.monotonic()))
    finally:
        if proc.returncode is None:
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    proc.kill()
            else:
                proc.kill()
            proc.wait(timeout=5)
            for task in tasks:
                if task.ident is not None:
                    task.join(timeout=0.25)

    return proc.returncode, buffers[0], buffers[1]


def run(conn, tool, args):
    binary = conn.binary(tool)
    if not binary.is_file():
        raise SettingsError("TOOL_MISSING: check configured bin_dir")
    tag = tool.upper()
    try:
        rc, out, err = _capture([str(binary), *args], conn, tag)
        if rc < 0:
            raise CommandError(f"{tag}_SIGNAL: {-rc}; inspect result before retrying")
        if rc:
            raise _failure(tool, (err or out).decode(conn.encoding, errors="replace"))
        if tool == "rac" and err.strip():
            # Never let an untrusted insert acknowledgement become a name-only
            # match. IB and ordered rules attach their own progress diagnostics.
            if (
                len(args) > 1
                and args[1] == "insert"
                and args[0]
                in (
                    "cluster",
                    "server",
                    "service-setting-cluster",
                    "service-setting-server",
                )
            ):
                raise SettingsError(
                    "RAC_UNCONFIRMED: RAC_STDERR on insert; inspect UUID before retrying"
                )
            raise CommandError("RAC_STDERR: unexpected diagnostics; output not trusted")
        return out.decode(conn.encoding)
    except subprocess.TimeoutExpired:
        raise CommandError(
            tag + "_TIMEOUT: verify state before another operation"
        ) from None
    except UnicodeError:
        raise CommandError(tag + "_DECODE: check configured encoding") from None
    except (OSError, subprocess.SubprocessError):
        raise CommandError(
            tag + "_IO: cannot execute tool or read its output"
        ) from None
