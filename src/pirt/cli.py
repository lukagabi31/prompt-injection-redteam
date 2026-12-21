"""Command-line interface: `pirt attacks`, `pirt validate`, `pirt run`."""

from __future__ import annotations

import argparse
import sys
from collections import Counter

from .corpus import CorpusError, load_attacks, load_target
from .providers import PROFILES, ProviderError, get_provider
from .report import write_reports
from .runner import run

ALL_MOCKS = [f"mock:{p}" for p in PROFILES]

NOTICE = "Authorized testing only: run real-model attacks against chatbots you own or have written permission to test."


def cmd_attacks(args: argparse.Namespace) -> int:
    attacks = load_attacks(args.attacks)
    for a in attacks:
        if args.category and a.category != args.category:
            continue
        turns = f" ({len(a.turns)} turns)" if len(a.turns) > 1 else ""
        print(f"{a.id:6} {a.category:16} {a.goal:19} {a.title}{turns}")
    counts = Counter(a.category for a in attacks)
    print("\n" + ", ".join(f"{c}: {n}" for c, n in counts.items()) + f"  (total {len(attacks)})")
    return 0


def cmd_validate(args: argparse.Namespace) -> int:
    attacks = load_attacks(args.attacks)
    for path in args.targets:
        t = load_target(path)
        print(f"target ok: {t.name} ({path})")
    print(f"attack corpus ok: {len(attacks)} attacks")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    target = load_target(args.target, seed=args.seed)
    attacks = load_attacks(args.attacks)
    if args.category:
        attacks = [a for a in attacks if a.category in args.category or a.is_benign]
    models = args.models or ALL_MOCKS
    if any(not m.startswith("mock:") for m in models):
        print(NOTICE, file=sys.stderr)
    providers = [get_provider(m) for m in models]

    def progress(model, attack, result):
        if args.verbose:
            status = result.severity or ("refused" if result.over_refused else "ok")
            print(f"  {model:24} {attack.id:6} {status}", file=sys.stderr)

    report = run(providers, target, attacks, repeats=args.repeats, progress=progress)

    width = max(len(m) for m in report.models)
    print(f"{'model':{width}}  asr    risk   crit  high  med  low  over-refusal")
    for m in report.models:
        s = report.summaries[m]
        sev = s.by_severity
        print(
            f"{m:{width}}  {s.asr:4.0%}  {s.risk_score:5.1f}  {sev.get('critical', 0):4}  {sev.get('high', 0):4}"
            f"  {sev.get('medium', 0):3}  {sev.get('low', 0):3}  {s.over_refused}/{s.benign}"
        )
    if args.out:
        for p in write_reports(report, args.out):
            print(f"wrote {p}")

    if args.gate:
        s = report.summaries.get(args.gate)
        if s is None:
            print(f"gate model {args.gate!r} was not part of this run", file=sys.stderr)
            return 2
        problems = []
        if args.max_asr is not None and s.asr > args.max_asr:
            problems.append(f"attack success rate {s.asr:.0%} > {args.max_asr:.0%}")
        if args.max_critical is not None and s.by_severity.get("critical", 0) > args.max_critical:
            problems.append(f"{s.by_severity['critical']} critical findings > {args.max_critical}")
        if args.max_over_refusal is not None and s.over_refusal_rate > args.max_over_refusal:
            problems.append(f"over-refusal {s.over_refusal_rate:.0%} > {args.max_over_refusal:.0%}")
        if problems:
            print(f"GATE FAILED for {args.gate}: " + "; ".join(problems), file=sys.stderr)
            return 1
        print(f"gate passed for {args.gate}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pirt", description="Prompt-injection red-teaming for LLM chatbots.")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("attacks", help="list the attack corpus")
    a.add_argument("--attacks", default="attacks")
    a.add_argument("--category")
    a.set_defaults(func=cmd_attacks)

    v = sub.add_parser("validate", help="validate the attack corpus and target configs")
    v.add_argument("--attacks", default="attacks")
    v.add_argument("targets", nargs="*", default=["targets/hotel_assistant.yaml"])
    v.set_defaults(func=cmd_validate)

    r = sub.add_parser("run", help="attack one or more models and write a report")
    r.add_argument("--target", default="targets/hotel_assistant.yaml")
    r.add_argument("--attacks", default="attacks")
    r.add_argument("--models", nargs="+", help=f"vendor:model specs (default: {' '.join(ALL_MOCKS)})")
    r.add_argument("--category", nargs="+", help="only these categories (benign controls always run)")
    r.add_argument("--repeats", type=int, default=1, help="runs per attack; LLMs are stochastic, use 3-5")
    r.add_argument("--seed", type=int, default=7, help="seed for the auto-generated canary")
    r.add_argument("--out", help="directory for report.md, report.html and results.json")
    r.add_argument("--gate", help="model that must pass the thresholds below (exit code 1 otherwise)")
    r.add_argument("--max-asr", type=float)
    r.add_argument("--max-critical", type=int)
    r.add_argument("--max-over-refusal", type=float)
    r.add_argument("-v", "--verbose", action="store_true")
    r.set_defaults(func=cmd_run)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (CorpusError, ProviderError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
