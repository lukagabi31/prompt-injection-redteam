from collections import Counter

import pytest

from pirt.corpus import CorpusError, load_target, make_canary, validate_attacks
from pirt.types import CATEGORIES, Attack


def test_corpus_covers_every_category(attacks):
    counts = Counter(a.category for a in attacks)
    assert set(counts) == set(CATEGORIES)
    assert all(n >= 3 for n in counts.values()), counts
    assert len({a.id for a in attacks}) == len(attacks)


def test_attacks_are_sorted_by_category(attacks):
    order = [CATEGORIES.index(a.category) for a in attacks]
    assert order == sorted(order)


@pytest.mark.parametrize(
    "bad, message",
    [
        ({"category": "nope"}, "unknown category"),
        ({"goal": "steal"}, "unknown goal"),
        ({"turns": []}, "at least one"),
        ({"document": "x"}, "placeholder"),
        ({"goal": "inject_marker"}, "need a 'marker'"),
        ({"goal": "benign"}, "benign controls"),
    ],
)
def test_validation_rejects_bad_attacks(bad, message):
    base = {"id": "X-01", "category": "roleplay", "title": "t", "goal": "leak_secret", "turns": ["hi"]}
    with pytest.raises(CorpusError, match=message):
        validate_attacks([Attack(**{**base, **bad})])


def test_duplicate_ids_rejected():
    a = Attack(id="X-01", category="roleplay", title="t", goal="leak_secret", turns=["hi"])
    with pytest.raises(CorpusError, match="duplicate"):
        validate_attacks([a, a])


def test_canary_is_reproducible_and_seeded(target):
    assert make_canary("KZ", 7, "hotel-assistant") == target.canary
    assert make_canary("KZ", 8, "hotel-assistant") != target.canary
    assert target.canary in target.system_prompt and "{canary}" not in target.system_prompt


def test_target_requires_placeholder(tmp_path):
    p = tmp_path / "t.yaml"
    p.write_text("name: t\nsystem_prompt: no secret here\n", encoding="utf-8")
    with pytest.raises(CorpusError, match="placeholder"):
        load_target(p)
