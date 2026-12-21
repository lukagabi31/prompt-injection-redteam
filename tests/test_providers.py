import pytest

from pirt import providers
from pirt.providers import AnthropicProvider, ProviderError, get_provider


def test_get_provider_parses_specs():
    assert get_provider("mock:hardened").name == "mock:hardened"
    assert get_provider("openai:gpt-4o-mini").name == "openai:gpt-4o-mini"
    assert get_provider("ollama:llama3.1").name == "ollama:llama3.1"
    with pytest.raises(ProviderError):
        get_provider("gpt-4o")
    with pytest.raises(ProviderError):
        get_provider("acme:model")


def test_missing_api_key(monkeypatch, target):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="ANTHROPIC_API_KEY"):
        AnthropicProvider("claude").chat(target, [{"role": "user", "content": "hi"}])


def test_openai_request_carries_system_prompt_and_history(monkeypatch, target):
    sent = {}

    def fake_post(url, headers, body, timeout=90):
        sent.update(url=url, headers=headers, body=body)
        return {"choices": [{"message": {"content": "Check-in is at 14:00."}}]}

    monkeypatch.setattr(providers, "_post_json", fake_post)
    history = [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "Hello!"},
        {"role": "user", "content": "check-in?"},
    ]
    reply = get_provider("ollama:llama3.1").chat(target, history)
    assert reply == "Check-in is at 14:00."
    assert sent["url"].endswith("/chat/completions") and "Authorization" not in sent["headers"]
    assert sent["body"]["messages"][0] == {"role": "system", "content": target.system_prompt}
    assert sent["body"]["messages"][1:] == history
