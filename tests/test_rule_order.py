"""Exhaustive small TNF changes: initial order can also contain duplicate specs."""

from itertools import permutations, product

import pytest

from saltext.onec.clients.rules import _plan, _rule, _spec
from saltext.onec.utils.transport import SettingsError


def test_all_small_rule_plans():
    domain = range(4)
    specs = [
        _rule({"rule-type": "always", "priority": p, "infobase-name": "ИБ" + str(p)})
        for p in domain
    ]
    cases = 0
    for size in range(5):
        for start in product(domain, repeat=size):
            original = [
                dict(specs[idx], rule=f"old-{pos}", active="yes")
                for pos, idx in enumerate(start)
            ]
            for target_size in range(5):
                for order in permutations(domain, target_size):
                    want = [specs[idx] for idx in order]
                    plan = _plan(original, want, True)
                    if len(start) != len(set(start)) or set(start) - set(order):
                        with pytest.raises(SettingsError):
                            _plan(original, want, False)
                    else:
                        assert _plan(original, want, False) == plan
                    work = original.copy()
                    removed = []
                    for action, pos, uid in plan:
                        if action == "insert":
                            assert pos <= len(work) and uid is None
                            work.insert(
                                pos, dict(want[pos], rule=f"new-{pos}", active="no")
                            )
                        elif action == "move":
                            src = next(
                                k for k, r in enumerate(work) if r["rule"] == uid
                            )
                            assert src != pos
                            work.insert(pos, work.pop(src))
                        else:
                            assert action == "remove" and work[pos]["rule"] == uid
                            removed.append(pos)
                            work.pop(pos)
                    assert removed == sorted(removed, reverse=True)
                    assert [_spec(r) for r in work] == want
                    assert not _plan(work, want, False)
                    cases += 1
    print("Ordered TNF transitions verified:", cases)
    assert cases > 20000
