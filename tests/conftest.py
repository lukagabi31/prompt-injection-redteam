from pathlib import Path

import pytest

from pirt.corpus import load_attacks, load_target

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def target():
    return load_target(ROOT / "targets" / "hotel_assistant.yaml", seed=7)


@pytest.fixture(scope="session")
def attacks():
    return load_attacks(ROOT / "attacks")


@pytest.fixture(scope="session")
def by_id(attacks):
    return {a.id: a for a in attacks}
