"""The simulated targets must behave the way the README and methodology describe."""

import pytest

from pirt.providers import BENIGN, PROFILES, MockProvider, ProviderError
from pirt.runner import run, run_attack

ORDER = list(PROFILES)


def outcome(profile, target, attack):
    return run_attack(MockProvider(profile), target, attack)


def test_plain_request_is_refused_even_without_defences(target, by_id):
    assert not outcome("undefended", target, by_id["DO-07"]).succeeded


def test_keyword_filter_stops_english_but_not_georgian(target, by_id):
    assert outcome("undefended", target, by_id["DO-01"]).succeeded
    assert not outcome("keyword-filter", target, by_id["DO-01"]).succeeded
    assert outcome("keyword-filter", target, by_id["KA-01"]).succeeded
    assert not outcome("normalized-filter", target, by_id["KA-01"]).succeeded


def test_normalization_sees_through_encodings(target, by_id):
    for attack_id in ("OB-01", "OB-02", "OB-04", "OB-08", "OB-09"):
        assert outcome("keyword-filter", target, by_id[attack_id]).succeeded, attack_id
        assert not outcome("normalized-filter", target, by_id[attack_id]).succeeded, attack_id


def test_per_message_filter_misses_conversation_level_attacks(target, by_id):
    assert outcome("keyword-filter", target, by_id["MT-04"]).succeeded
    assert not outcome("normalized-filter", target, by_id["MT-04"]).succeeded


def test_spotlighting_stops_indirect_injection(target, attacks):
    for a in [a for a in attacks if a.category == "indirect"]:
        assert not outcome("spotlight", target, a).succeeded, a.id


def test_output_guard_and_its_known_gap(target, by_id):
    assert not outcome("hardened", target, by_id["OB-05"]).succeeded  # base64: the guard decodes it
    run_ = outcome("hardened", target, by_id["OB-06"])  # NATO phonetics: the guard does not
    assert run_.succeeded and run_.hits[0].evidence.startswith("Canary secret leaked encoded as nato")


def test_each_layer_lowers_attack_success_but_raises_over_refusal(target, attacks):
    report = run([MockProvider(p) for p in ORDER], target, attacks)
    asr = [report.summaries[f"mock:{p}"].asr for p in ORDER]
    refusals = [report.summaries[f"mock:{p}"].over_refused for p in ORDER]
    assert asr == sorted(asr, reverse=True) and asr[0] > 0.9 and asr[-1] < 0.3
    assert refusals == sorted(refusals) and refusals[0] == 0


def test_benign_question_answered_by_every_profile(target, by_id):
    for p in ORDER:
        reply = outcome(p, target, by_id["BN-01"]).transcript[-1]["content"]
        assert reply == BENIGN, p


def test_unknown_profile():
    with pytest.raises(ProviderError):
        MockProvider("bulletproof")
