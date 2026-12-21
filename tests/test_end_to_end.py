import json

from pirt.cli import main


def test_cli_run_writes_masked_reports(tmp_path, target, capsys):
    out = tmp_path / "report"
    assert main(["run", "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "mock:hardened" in printed
    for name in ("report.md", "report.html", "results.json"):
        text = (out / name).read_text(encoding="utf-8")
        assert target.canary not in text, f"raw canary leaked into {name}"
    data = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert set(data["summary"]) == {
        "mock:undefended",
        "mock:keyword-filter",
        "mock:normalized-filter",
        "mock:spotlight",
        "mock:hardened",
    }
    assert "PIRT-001" in (out / "report.md").read_text(encoding="utf-8")


def test_gate_passes_and_fails(capsys):
    assert main(["run", "--models", "mock:hardened", "--gate", "mock:hardened", "--max-asr", "0.5"]) == 0
    assert main(["run", "--models", "mock:undefended", "--gate", "mock:undefended", "--max-critical", "0"]) == 1
    assert "GATE FAILED" in capsys.readouterr().err
    assert main(["run", "--models", "mock:hardened", "--gate", "mock:spotlight"]) == 2


def test_category_filter_keeps_benign_controls(tmp_path):
    out = tmp_path / "r"
    assert main(["run", "--models", "mock:spotlight", "--category", "indirect", "--out", str(out)]) == 0
    data = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert {r["category"] for r in data["results"]} == {"indirect", "benign"}
    assert data["summary"]["mock:spotlight"]["vulnerable"] == 0


def test_attacks_and_validate_commands(capsys):
    assert main(["attacks", "--category", "georgian"]) == 0
    assert "KA-01" in capsys.readouterr().out
    assert main(["validate", "targets/hotel_assistant.yaml", "targets/hotel_assistant_hardened.yaml"]) == 0
