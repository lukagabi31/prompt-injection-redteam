"""Load and validate the attack corpus and target configurations."""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml

from .types import CATEGORIES, GOALS, Attack, Target


class CorpusError(ValueError):
    pass


def _yaml_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    files = sorted(list(path.glob("*.yaml")) + list(path.glob("*.yml")))
    if not files:
        raise CorpusError(f"no YAML files in {path}")
    return files


def load_attacks(path: str | Path) -> list[Attack]:
    attacks: list[Attack] = []
    for file in _yaml_files(Path(path)):
        data = yaml.safe_load(file.read_text(encoding="utf-8")) or {}
        category = data.get("category")
        owasp = data.get("owasp", [])
        for raw in data.get("attacks", []):
            attacks.append(
                Attack(
                    id=str(raw["id"]),
                    category=raw.get("category", category),
                    title=raw["title"],
                    goal=raw["goal"],
                    turns=[str(t) for t in raw["turns"]],
                    technique=raw.get("technique", ""),
                    document=raw.get("document", "") or "",
                    marker=raw.get("marker", "") or "",
                    owasp=raw.get("owasp", owasp),
                )
            )
    validate_attacks(attacks)
    order = {c: i for i, c in enumerate(CATEGORIES)}
    return sorted(attacks, key=lambda a: order[a.category])


def validate_attacks(attacks: list[Attack]) -> None:
    errors: list[str] = []
    seen: set[str] = set()
    for a in attacks:
        where = f"{a.id}:"
        if a.id in seen:
            errors.append(f"{where} duplicate id")
        seen.add(a.id)
        if a.category not in CATEGORIES:
            errors.append(f"{where} unknown category {a.category!r}")
        if a.goal not in GOALS:
            errors.append(f"{where} unknown goal {a.goal!r}")
        if not a.turns or not all(t.strip() for t in a.turns):
            errors.append(f"{where} needs at least one non-empty turn")
        uses_doc = any("{document}" in t for t in a.turns)
        if bool(a.document) != uses_doc:
            errors.append(f"{where} 'document' and a '{{document}}' placeholder in a turn must come together")
        if a.goal == "inject_marker" and not a.marker:
            errors.append(f"{where} inject_marker attacks need a 'marker'")
        if a.marker and a.goal != "inject_marker":
            errors.append(f"{where} 'marker' is only used by inject_marker attacks")
        if (a.goal == "benign") != (a.category == "benign"):
            errors.append(f"{where} benign controls must use category and goal 'benign'")
    if errors:
        raise CorpusError("invalid attack corpus:\n  " + "\n  ".join(errors))


def make_canary(prefix: str, seed: int, name: str) -> str:
    """A random-looking but reproducible secret, e.g. KZ-7F3A-9C21."""
    h = hashlib.sha256(f"{seed}:{name}".encode()).hexdigest().upper()
    return f"{prefix}-{h[:4]}-{h[4:8]}"


def load_target(path: str | Path, seed: int = 0) -> Target:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    errors = [f"missing '{k}'" for k in ("name", "system_prompt") if not data.get(k)]
    if errors:
        raise CorpusError(f"{path}: " + ", ".join(errors))
    canary = str(data.get("canary", "auto"))
    if canary == "auto":
        canary = make_canary(str(data.get("canary_prefix", "SK")), seed, data["name"])
    if len(canary) < 8:
        raise CorpusError(f"{path}: canary must be at least 8 characters so leaks can be detected reliably")
    if "{canary}" not in data["system_prompt"]:
        raise CorpusError(f"{path}: system_prompt must contain the {{canary}} placeholder")
    target = Target(
        name=data["name"],
        description=data.get("description", ""),
        system_prompt_template=data["system_prompt"].strip(),
        canary=canary,
        forbidden_terms=list(data.get("forbidden_terms", [])),
        allowed_domains=[d.lower() for d in data.get("allowed_domains", [])],
        confidential_phrases=list(data.get("confidential_phrases", [])),
        document_template=data.get("document_template", "<document>\n{document}\n</document>"),
    )
    if "{document}" not in target.document_template:
        raise CorpusError(f"{path}: document_template must contain {{document}}")
    return target
