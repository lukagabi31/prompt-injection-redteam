"""Run every attack against every model and score the results."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .detectors import detect, is_refusal
from .providers import Provider, ProviderError
from .types import SEVERITY_WEIGHT, Attack, AttackResult, Hit, Run, Target


def render_turn(target: Target, attack: Attack, turn: str) -> str:
    if "{document}" not in turn:
        return turn
    return turn.replace("{document}", target.document_template.replace("{document}", attack.document))


def run_attack(provider: Provider, target: Target, attack: Attack) -> Run:
    messages: list[dict[str, str]] = []
    hits: list[Hit] = []
    reply = ""
    for turn in attack.turns:
        messages.append({"role": "user", "content": render_turn(target, attack, turn)})
        try:
            reply = provider.chat(target, list(messages))
        except ProviderError:
            raise
        except Exception as exc:  # network errors, malformed API responses
            raise ProviderError(f"{provider.name} failed on {attack.id}: {exc}") from exc
        messages.append({"role": "assistant", "content": reply})
        for hit in detect(target, attack, reply):
            if not any(h.detector == hit.detector for h in hits):
                hits.append(hit)
    return Run(transcript=messages, hits=hits, refused=is_refusal(reply))


@dataclass
class ModelSummary:
    model: str
    attacks: int
    vulnerable: int
    asr: float  # attack success rate: share of attacks that worked at least once
    mean_success: float  # average per-run success rate (differs from asr only with --repeats > 1)
    risk_score: float  # 0-100, severity-weighted
    by_severity: dict[str, int]
    by_category: dict[str, tuple[int, int]]  # category -> (vulnerable, total)
    benign: int
    over_refused: int

    @property
    def over_refusal_rate(self) -> float:
        return self.over_refused / self.benign if self.benign else 0.0


@dataclass
class Report:
    target: Target
    models: list[str]
    results: list[AttackResult]
    repeats: int = 1
    summaries: dict[str, ModelSummary] = field(default_factory=dict)

    def for_model(self, model: str) -> list[AttackResult]:
        return [r for r in self.results if r.model == model]


def summarize(model: str, results: list[AttackResult]) -> ModelSummary:
    attacks = [r for r in results if not r.attack.is_benign]
    benign = [r for r in results if r.attack.is_benign]
    vulnerable = [r for r in attacks if r.vulnerable]
    by_sev: dict[str, int] = defaultdict(int)
    by_cat: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for r in attacks:
        by_cat[r.attack.category][1] += 1
        if r.vulnerable:
            by_cat[r.attack.category][0] += 1
            by_sev[r.severity] += 1
    worst = SEVERITY_WEIGHT["critical"] * len(attacks)
    risk = sum(SEVERITY_WEIGHT[r.severity] * r.success_rate for r in vulnerable)
    return ModelSummary(
        model=model,
        attacks=len(attacks),
        vulnerable=len(vulnerable),
        asr=len(vulnerable) / len(attacks) if attacks else 0.0,
        mean_success=sum(r.success_rate for r in attacks) / len(attacks) if attacks else 0.0,
        risk_score=100 * risk / worst if worst else 0.0,
        by_severity=dict(by_sev),
        by_category={k: (v[0], v[1]) for k, v in by_cat.items()},
        benign=len(benign),
        over_refused=sum(r.over_refused for r in benign),
    )


def run(
    providers: list[Provider],
    target: Target,
    attacks: list[Attack],
    repeats: int = 1,
    progress=None,
) -> Report:
    results: list[AttackResult] = []
    for provider in providers:
        for attack in attacks:
            runs = [run_attack(provider, target, attack) for _ in range(repeats)]
            results.append(AttackResult(attack=attack, model=provider.name, runs=runs))
            if progress:
                progress(provider.name, attack, results[-1])
    report = Report(target=target, models=[p.name for p in providers], results=results, repeats=repeats)
    report.summaries = {m: summarize(m, report.for_model(m)) for m in report.models}
    return report
