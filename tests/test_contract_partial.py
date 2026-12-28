"""Partial writes must not be hidden or confused with plans."""

import pytest

from saltext.onec.utils import errors, state


@pytest.mark.parametrize("test,private", [(False, False), (True, False), (False, True)])
def test_verified_prefix_only(test, private):
    changes = {
        "rules": {
            "operations": [
                {
                    "action": "insert",
                    "position": 0,
                    "rule": "12345678-1234-4234-8234-123456789abc",
                }
            ]
        }
    }
    if private:
        changes["rules"]["password"] = "CANARY"
    kind = errors.PartialChangeError

    def fail(**kw):
        raise kind("RULE_UNCONFIRMED: CANARY", changes)

    result = state._apply(
        {"onec_rule.reconcile": fail},
        {"test": test},
        "onec_rule.reconcile",
        {"name": "lab"},
        None,
        False,
        True,
    )
    assert result["result"] is False
    assert result["changes"] == ({} if test or private else changes)
    assert "CANARY" not in str(result)
