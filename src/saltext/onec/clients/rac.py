"""Per-invocation RAC context. Nothing is cached globally between Salt calls."""

from saltext.onec.utils.credentials import credential, profile_entry
from saltext.onec.utils.transport import SettingsError, connection, run


class RacClient:
    def __init__(self, opts, pillar, profile=None):
        self._opts = opts
        self._pillar = pillar
        self.profile = profile
        self._connection = None

    def run(self, args):
        if self._connection is None:
            self._connection = connection(self._opts, self.profile)
        return run(self._connection, "rac", [*args, self._connection.ras])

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
