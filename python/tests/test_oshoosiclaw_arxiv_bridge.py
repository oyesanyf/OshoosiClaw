"""Zero-mock end-to-end tests for OshoosiClaw's arxiv-to-code bridge, CLI wiring, and MCP tools."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

OSHOOSI_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = OSHOOSI_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import arxiv_to_code_bridge  # noqa: E402


def test_oshoosi_bridge_status_and_capabilities(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    status = arxiv_to_code_bridge.get_oshoosi_arxiv_to_code_status()
    assert status["status"] == "operational"
    assert status["bridge"] == "oshoosiclaw-arxiv-to-code"
    assert status["offline_mode"] is True
    assert status["gpu_or_cpu_mode"] in ("gpu", "cpu")
    assert isinstance(status["lean_wdac_blocked"], bool)
    assert "lean4" in status["verifier_backends"]
    assert "topic_autoresearch_ratchet" in status["capabilities"]
    assert "shinkaevolve_openevolve_hybrid" in status["capabilities"]
    assert "dream_rsi_nextgen_rl_dapo" in status["capabilities"]
    assert "oshoosi_rust_and_cedar_synthesis" in status["capabilities"]


@pytest.mark.parametrize(
    "bad_ref",
    [
        "",
        "http://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/org/repo",
        "https://evil.example.com/org/repo",
        "file:///etc/passwd",
        r"C:\Windows\System32",
        "/etc/passwd",
    ],
)
def test_oshoosi_bridge_rejects_ssrf_and_local_repo_paths(bad_ref: str) -> None:
    with pytest.raises(ValueError, match="Access denied"):
        arxiv_to_code_bridge.validate_public_github_repo_ref(bad_ref)


def test_oshoosi_bridge_discover_and_convert_github_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    disc = arxiv_to_code_bridge.discover_papers_and_github_repos(
        query="agentic principal chain delegation",
        max_papers=3,
        max_repos=3,
        offline=True,
    )
    assert len(disc.get("papers") or []) >= 1
    assert len(disc.get("repositories") or []) >= 1

    conv = arxiv_to_code_bridge.convert_github_repo_for_oshoosi(
        repo_url="https://github.com/xmuruaga/bounded-agents",
        topic="bounded agent delegation",
        output_dir=str(tmp_path / "repo_out"),
        evolve=True,
        evolve_mode="hybrid",
        generations=1,
        num_islands=1,
        evolve_count=1,
        use_ollama_llm=False,
        verify_formal_gate=False,
        offline=True,
    )
    assert conv["source_type"] == "github_repo"
    assert conv["repo_url"] == "https://github.com/xmuruaga/bounded-agents"
    assert "def scan_and_score_payload" in conv["active_python_code"]
    assert conv["evolution_report"] is not None
    assert "printable_code_bundle_markdown" in conv
    assert "cedar" in conv["printable_code_bundle_markdown"].lower()


def test_oshoosi_bridge_evolve_rl_and_rust_cedar_pipeline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    res = arxiv_to_code_bridge.evolve_and_verify_oshoosi_defense(
        arxiv_id="2608.15888",
        evolve_mode="hybrid",
        generations=1,
        num_islands=1,
        evolve_count=1,
        use_ollama_llm=False,
        run_rl=True,
        rl_cycles=1,
        rl_budget=4,
        verify_formal=False,
        output_dir=str(tmp_path / "evolve_rl"),
    )
    assert res["arxiv_id"] == "2608.15888"
    assert res["evolve_report"]["champion_fitness"] is not None
    assert res["rl_report"] is not None
    assert res["rl_report"]["nextgen_rl_enabled"] is True
    assert "production_rust_code" in res["oshoosi_rust_and_cedar"]
    assert "cedar_policies" in res["oshoosi_rust_and_cedar"]


def test_oshoosi_bridge_topic_autoresearch_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ARXIV_TO_CODE_OFFLINE", "1")
    out_dir = tmp_path / "topic_ar"
    res = arxiv_to_code_bridge.run_oshoosi_topic_autoresearch(
        topic="bounded agent delegation security",
        arxiv_id="2608.15888",
        max_iterations=1,
        budget_seconds=25.0,
        output_dir=str(out_dir),
        evolve_mode="hybrid",
        evolve_generations=1,
        enable_dream_rsi=True,
        enable_nextgen_rl=True,
        enable_rlvr_dapo=True,
        run_provers=False,
        use_llm=False,
        offline=True,
    )
    ar = res["autoresearch_result"]
    assert ar["status"] == "completed"
    tsv_path = Path(ar["artifact_paths"]["results_tsv"])
    assert tsv_path.is_file()
    assert res["oshoosi_rust_and_cedar"] is not None


def test_oshoosi_cli_and_mcp_server_static_bridge_wiring() -> None:
    feed_path = SCRIPTS_DIR / "arxiv_langextract_feed.py"
    mcp_path = SCRIPTS_DIR / "arxiv_langextract_mcp_server.py"

    feed_src = feed_path.read_text(encoding="utf-8")
    feed_tree = ast.parse(feed_src, filename=str(feed_path))
    assert "arxiv_to_code_bridge" in feed_src
    for flag in ("--autoresearch", "--discover-repos", "--repo-url", "--evolves", "--rl", "--verify-formal"):
        assert flag in feed_src, f"Missing CLI flag {flag} in arxiv_langextract_feed.py"
    assert isinstance(feed_tree, ast.Module)

    mcp_src = mcp_path.read_text(encoding="utf-8")
    mcp_tree = ast.parse(mcp_src, filename=str(mcp_path))
    defined_fns = {
        n.name
        for n in ast.walk(mcp_tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    for tool_name in (
        "langextract_status",
        "search_and_rank_breakout_articles",
        "extract_and_ground_article",
        "ingest_ranked_articles_to_killswitch",
        "rank_arxiv_security_papers",
        "extract_grounded_breakout_vectors",
        "audit_defense_coverage",
        "run_oshoosi_autoresearch_pipeline",
        "discover_and_convert_github_repo",
        "evolve_and_verify_defense_code",
    ):
        assert tool_name in defined_fns, f"Missing MCP tool {tool_name} in arxiv_langextract_mcp_server.py"
