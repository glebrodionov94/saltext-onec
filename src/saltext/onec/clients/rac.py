"""Per-invocation RAC context. Nothing is cached globally between Salt calls."""

import time
from dataclasses import replace

from saltext.onec.utils.credentials import credential, profile_entry
from saltext.onec.utils.transport import SettingsError, connection, run


class RacClient:
    def __init__(self, opts, pillar, profile=None):
        self._opts = opts
        self._pillar = pillar
        self.profile = profile
        self._connection = None

    def _bound(self):
        if self._connection is None:
            self._connection = connection(self._opts, self.profile)
        return self._connection

    def local_help(self, scope):
        """Query local RAC admin syntax, never RAS permissions."""
        if scope not in ("agent", "cluster"):
            raise SettingsError("AUTH_INVALID: invalid administration scope")
        return run(self._bound(), "rac", ["help", scope])

    def run(self, args, *, deadline=None):
        conn = self._bound()
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SettingsError("DRAIN_TIMEOUT: idle check exceeded deadline")
            conn = replace(conn, timeout=min(remaining, conn.timeout))
        # A local version probe must use the bound binary, without a RAS endpoint.
        argv = list(args)
        if argv != ["--version"]:
            argv.append(conn.ras)
        return run(conn, "rac", argv)

    def entry(self, ref):
        return profile_entry(self._pillar, ref)

    def credentials(self, ref):
        return credential(self._pillar, ref)

    def auth(self, ref, scope="cluster"):
        if scope not in ("agent", "cluster", "infobase"):
            raise SettingsError("AUTH_INVALID: invalid scope")
        if ref is None:
            return []
        user, pwd = self.credentials(ref)
        return [f"--{scope}-user={user}", f"--{scope}-pwd={pwd}"]
