"""OpenCode Go support: presets, factory routes, session header, env inherit.

Offline only — adapters are constructed, headers inspected; no HTTP calls.
"""
import pytest

from scopeforge_engine.models.anthropic_compat import AnthropicCompatAdapter
from scopeforge_engine.models.factory import build_adapter
from scopeforge_engine.models.openai_compat import OpenAICompatAdapter
from scopeforge_engine.models.presets import PRESETS, build_preset_adapter, preset_names
from scopeforge_engine.models.secrets import CredentialRef


@pytest.fixture()
def oc_key(monkeypatch):
    monkeypatch.setenv("OPENCODE_API_KEY", "sk-opencode-test-value")
    return CredentialRef(kind="env", target="OPENCODE_API_KEY")


def test_opencode_go_presets_registered():
    assert "opencode-go" in preset_names()
    assert "opencode-go-anthropic" in preset_names()
    assert PRESETS["opencode-go"]["default_base_url"] == "https://opencode.ai/zen/go/v1"
    assert PRESETS["opencode-go-anthropic"]["default_base_url"] == "https://opencode.ai/zen/go"
    assert PRESETS["opencode-go-anthropic"]["type"] == "anthropic-compat"


def test_opencode_go_openai_preset_headers(oc_key):
    adapter = build_preset_adapter("opencode-go", credential=oc_key)
    assert isinstance(adapter, OpenAICompatAdapter)
    assert adapter.base_url == "https://opencode.ai/zen/go/v1"
    headers = adapter._headers()
    assert headers["Authorization"] == "Bearer sk-opencode-test-value"
    assert headers.get("x-opencode-session"), "session header must be set for Zen sticky routing"


def test_opencode_go_anthropic_preset_headers(oc_key):
    adapter = build_preset_adapter("opencode-go-anthropic", credential=oc_key)
    assert isinstance(adapter, AnthropicCompatAdapter)
    assert adapter.base_url == "https://opencode.ai/zen/go"
    headers = adapter._headers()
    assert headers["x-api-key"] == "sk-opencode-test-value"
    assert headers.get("x-opencode-session")


def test_factory_routes_opencode_go(oc_key):
    a1 = build_adapter("opencode-go", credential=oc_key)
    assert isinstance(a1, OpenAICompatAdapter)
    a2 = build_adapter("opencode-go-anthropic", credential=oc_key)
    assert isinstance(a2, AnthropicCompatAdapter)
    # Explicit base_url override still wins over preset default.
    a3 = build_adapter("opencode-go", base_url="https://opencode.ai/zen/go/v1/", credential=oc_key)
    assert a3.base_url == "https://opencode.ai/zen/go/v1"


def test_extra_headers_generic():
    adapter = OpenAICompatAdapter(
        base_url="https://example.com/v1",
        extra_headers={"X-Custom": "1"})
    assert adapter._headers()["X-Custom"] == "1"


def test_langchain_factory_inherits_opencode_key(monkeypatch):
    """CUSTOM provider + opencode.ai base must resolve OPENCODE_API_KEY (no mock)."""
    pytest.importorskip("langchain_openai")
    from scopeforge_engine.llm_providers.factory import create_chat_model
    from scopeforge_engine.llm_providers.models import LLMConfig, ProviderType

    monkeypatch.setenv("OPENCODE_API_KEY", "sk-opencode-test-value")
    cfg = LLMConfig(
        name="opencode-go-kimi",
        provider=ProviderType.CUSTOM,
        model="kimi-k2.7-code",
        api_base="https://opencode.ai/zen/go/v1",
    )
    model_obj = create_chat_model(cfg)
    assert type(model_obj).__name__ == "ChatOpenAI", (
        f"expected real ChatOpenAI, got mock fallback: {model_obj!r}")
