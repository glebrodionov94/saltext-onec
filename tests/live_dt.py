"""Opt-in native validation against a new, private file database only."""

import hashlib
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path
from uuid import UUID, uuid4

NAME = "ПроверкаВосстановления"
MODULE = Path("CommonModules/BackupProof/Ext/Module.bsl")
SOURCE = 'Function TrialMarker() Export\n    Return "QA-2026";\nEndFunction\n'


def proof(path):
    body = (path / MODULE).read_text(encoding="utf-8-sig")
    if body.strip() != SOURCE.strip():
        raise ValueError("BSL content mismatch")
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def prepare(out):
    """Use only the export produced by the native binary from our fresh DB."""
    f = out / "Configuration.xml"
    text = f.read_text(encoding="utf-8-sig")
    if (
        text.count('<Configuration uuid="') != 1
        or text.count("<Name>") != 1
        or text.count("</ChildObjects>") != 1
        or text.count("<Version/>") != 1
        or (out / "CommonModules").exists()
    ):
        raise ValueError("unexpected starting configuration")
    uid = str(UUID(text.split('<Configuration uuid="')[1].split('"')[0]))
    header = text[: text.index("<Configuration uuid=")]
    module = (
        header + f'<CommonModule uuid="{uuid4()}"><Properties>'
        "<Name>BackupProof</Name><Synonym/><Comment/><Global>false</Global>"
        "<ClientManagedApplication>false</ClientManagedApplication><Server>true</Server>"
        "<ExternalConnection>false</ExternalConnection><ClientOrdinaryApplication>false</ClientOrdinaryApplication>"
        "<ServerCall>false</ServerCall><Privileged>false</Privileged>"
        "<ReturnValuesReuse>DontUse</ReturnValuesReuse></Properties></CommonModule></MetaDataObject>"
    )
    (out / MODULE).parent.mkdir(parents=True)
    (out / MODULE).write_text(SOURCE, encoding="utf-8-sig")
    (out / "CommonModules/BackupProof.xml").write_text(module, encoding="utf-8-sig")
    text = re.sub("<Name>.*?</Name>", f"<Name>{NAME}</Name>", text, count=1)
    text = text.replace("<Version/>", "<Version>1.0.7</Version>")
    text = text.replace(
        "</ChildObjects>", "<CommonModule>BackupProof</CommonModule></ChildObjects>"
    )
    f.write_text(text, encoding="utf-8-sig")
    return uid


def digest(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.digest()


def qualify(root, ibcmd, call, *, approve=False):
    """Supply the private CLI adapter, verified binary and trusted parent directory."""
    if approve is not True or not __debug__:
        raise ValueError("explicit approval and assertions required")
    if (
        not root.is_absolute()
        or root.resolve() != root
        or not ibcmd.is_absolute()
        or not ibcmd.is_file()
    ):
        raise ValueError("invalid native test paths")
    with tempfile.TemporaryDirectory(dir=root, prefix="dt-") as tmp:
        work = Path(tmp)
        private = work / "data"
        private.mkdir()
        db = work / "source"
        backup = work / "trial.dt"
        dest = work / "restored"

        def native(target, *args):
            result = subprocess.run(
                [
                    str(ibcmd),
                    "config",
                    *args,
                    "--data=" + str(private),
                    "--db-path=" + str(target),
                ],
                cwd=work,
                timeout=90,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                shell=False,
            )
            if result.returncode:
                raise RuntimeError(
                    "ibcmd config " + args[0] + " failed: " + str(result.returncode)
                )

        def export(target, name):
            output = work / name
            output.mkdir()
            native(target, "export", "--force", str(output))
            return output

        def dump(target, path):
            result = call(
                "onec_ibcmd.dump_file",
                "db_path=" + str(target),
                "destination=" + str(path),
            )
            try:
                output = path.lstat()
            except OSError as exc:
                raise ValueError(f"cannot verify {path.name}") from exc
            attributes = getattr(output, "st_file_attributes", 0)
            if (
                not stat.S_ISREG(output.st_mode)
                or output.st_nlink != 1
                or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or output.st_size <= 0
            ):
                raise ValueError(f"invalid DT output: {path.name}")
            if (
                not isinstance(result, dict)
                or type(result.get("bytes")) is not int
                or result != {"path": str(path), "bytes": output.st_size}
            ):
                raise ValueError(f"invalid dump report: {path.name}")
            return output.st_size

        call("onec_ibcmd.create_file", "db_path=" + str(db))
        baseline = export(db, "template")
        uid = prepare(baseline)
        native(db, "import", str(baseline))
        native(db, "apply")
        original = proof(export(db, "before"))
        source_hash = digest(db / "1Cv8.1CD")
        info = call("onec_ibcmd.config_info", "db_path=" + str(db))
        assert info == {"name": NAME, "id": uid, "metadata_count": 4}, "source metadata"
        dt_bytes = dump(db, backup)
        archive_hash = digest(backup)
        call("onec_ibcmd.restore_file", "source=" + str(backup), "db_path=" + str(dest))
        restored_hash = digest(dest / "1Cv8.1CD")
        assert info == call("onec_ibcmd.config_info", "db_path=" + str(dest)), (
            "restored metadata"
        )
        mirror = work / "mirror"
        mirror.mkdir()
        shutil.copyfile(dest / "1Cv8.1CD", mirror / "1Cv8.1CD")
        assert original == proof(export(mirror, "after")), "restored BSL"
        dump(dest, work / "again.dt")
        assert digest(db / "1Cv8.1CD") == source_hash and digest(backup) == archive_hash
        assert digest(dest / "1Cv8.1CD") == restored_hash
        report = dict(
            metadata_count=info["metadata_count"],
            bsl_sha256=original,
            dt_bytes=dt_bytes,
        )
    assert not work.exists()
    return report
