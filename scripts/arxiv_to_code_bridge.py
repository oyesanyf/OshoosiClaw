#!/usr/bin/env python3
"""
scripts/arxiv_to_code_bridge.py
======================================================================================
Unified OshoosiClaw bridge to the embedded `python/src/arxiv_to_code` engine.

Connects OshoosiClaw's Rust & Cedar defense synthesis (`scripts/arxiv_paper2code_generator.py`),
CLI (`scripts/arxiv_langextract_feed.py`), and MCP server (`scripts/arxiv_langextract_mcp_server.py`)
to the full `arxiv-to-code` capabilities:
  1. Topic-based autonomous research ratchet (`run_topic_autoresearch_pipeline`) with
     `AUTORESEARCH_PROGRAM.md` and TSV experiment ledgers.
  2. Concurrent arXiv paper + GitHub repository discovery (`search_and_rank_papers_and_repos`)
     and SSRF-safe GitHub repo-to-code conversion (`synthesize_code_from_repo`).
  3. Combined ShinkaEvolve + OpenEvolve evolutionary optimization (`run_combined_shinka_openevolve`)
     with opt-in Ollama LLM mutations and generic `# EVOLVE-BLOCK` support.
  4. Dream-RSI + Experience-Handoff RL (ACE-RL) + R^2 Flow/RSIPO Skill Co-Evolution +
     RLVR-DAPO/Dr. GRPO (`run_nextgen_rl_rsi_optimization`).
  5. Multi-prover formal verification including Lean 4 / Lake with Win32 WDAC fallback
     (`run_multi_ecosystem_verification`, `detect_all_verifiers`, `get_lean_versions`).
"""

from __future__ import annotations

import os
import sys
import urllib.parse
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
PYTHON_SRC_DIR = REPO_ROOT / "python" / "src"
SCRIPTS_DIR = REPO_ROOT / "scripts"

for _p in (str(PYTHON_SRC_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import arxiv_paper2code_generator  # noqa: E402
import arxiv_to_code  # noqa: E402
from arxiv_to_code.autoresearch_engine import run_topic_autoresearch_pipeline  # noqa: E402
from arxiv_to_code.dream_rsi_engine import run_nextgen_rl_rsi_optimization  # noqa: E402
from arxiv_to_code.dynarot import detect_live_hardware, probe_ollama_models  # noqa: E402
from arxiv_to_code.evolve_engine import run_combined_shinka_openevolve  # noqa: E402
from arxiv_to_code.langextract_engine import (  # noqa: E402
    compute_article_rank,
    extract_grounded_breakouts,
    fetch_paper_by_id,
    normalize_arxiv_id,
    search_and_rank_papers_and_repos,
)
from arxiv_to_code.lean_provisioner import get_lean_versions  # noqa: E402
from arxiv_to_code.multi_prover_orchestrator import run_multi_ecosystem_verification  # noqa: E402
from arxiv_to_code.python_code_generator import (  # noqa: E402
    synthesize_code_from_repo,
    synthesize_production_python_code,
)
from arxiv_to_code.repo_discovery import is_ssrf_blocked_host, parse_github_repo_slug  # noqa: E402
from arxiv_to_code.spec_extractor import extract_paper_specification  # noqa: E402
from arxiv_to_code.verifier_provisioner import detect_all_verifiers  # noqa: E402

_ALLOWED_GITHUB_HOSTS = frozenset({"github.com", "www.github.com"})


def _is_offline_mode(offline: bool | None = None) -> bool:
    if offline is not None:
        return bool(offline)
    return os.environ.get("ARXIV_TO_CODE_OFFLINE", "").strip().lower() in ("1", "true", "yes", "on")


def validate_public_github_repo_ref(repo_ref: str) -> str:
    """
    Fail-closed validator for repository references supplied via OshoosiClaw CLI/MCP.
    Permits only valid public GitHub `owner/repo` slugs or `https://github.com/owner/repo` URLs
    and rejects SSRF targets, non-GitHub origins, and local filesystem paths.
    """
    raw = (repo_ref or "").strip()
    if not raw:
        raise ValueError("Access denied: empty repository reference.")
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Access denied: unsupported URI scheme '{scheme}'.")
        if is_ssrf_blocked_host(host) or host not in _ALLOWED_GITHUB_HOSTS:
            raise ValueError(f"Access denied: repository host '{host}' is not an allowed public GitHub host.")
    elif raw.startswith(("/", "\\", "~", ".")) or (len(raw) >= 2 and raw[1] == ":"):
        raise ValueError("Access denied: local filesystem repository paths are blocked by default.")

    slug = parse_github_repo_slug(raw)
    if not slug:
        raise ValueError(f"Access denied: '{raw}' is not a valid public GitHub repository URL or owner/repo slug.")
    return f"https://github.com/{slug[0]}/{slug[1]}"


def get_oshoosi_arxiv_to_code_status() -> dict[str, Any]:
    """Returns live status for OshoosiClaw's embedded arxiv-to-code engine, Lean/Lake/WDAC, and provers."""
    hw = detect_live_hardware()
    offline = _is_offline_mode()
    if offline:
        ollama_online, installed_models = False, []
    else:
        ollama_online, installed_models = probe_ollama_models(timeout_sec=0.4)
    lean_info = get_lean_versions()
    verifiers = detect_all_verifiers()
    return {
        "bridge": "oshoosiclaw-arxiv-to-code",
        "status": "operational",
        "arxiv_to_code_version": getattr(arxiv_to_code, "__version__", "1.0.0"),
        "embedded_python_src": str(PYTHON_SRC_DIR),
        "offline_mode": offline,
        "gpu_or_cpu_mode": "gpu" if hw.gpu_name and hw.gpu_vram_free_gb > 0.0 else "cpu",
        "free_ram_gb": round(float(hw.free_ram_gb), 2),
        "ollama_available": bool(ollama_online),
        "ollama_installed_models_count": len(installed_models),
        "lean_available": bool(lean_info.get("installed", False)),
        "lake_available": bool(lean_info.get("installed", False) and (lean_info.get("binaries") or {}).get("lake")),
        "lean_wdac_blocked": bool(lean_info.get("wdac_blocked", False)),
        "lean_versions": lean_info.get("versions", {}),
        "verifier_backends": sorted((verifiers.get("backends") or {}).keys()),
        "capabilities": [
            "topic_autoresearch_ratchet",
            "github_repo_discovery_and_conversion",
            "shinkaevolve_openevolve_hybrid",
            "dream_rsi_nextgen_rl_dapo",
            "multi_prover_lean4_lake_wdac_resilient",
            "oshoosi_rust_and_cedar_synthesis",
        ],
    }


def discover_papers_and_github_repos(
    query: str = "LLM agent sandbox escape breakout",
    max_papers: int = 5,
    max_repos: int = 5,
    offline: bool | None = None,
) -> dict[str, Any]:
    """Concurrently discovers and ranks novel arXiv papers and GitHub repositories."""
    allow_net = not _is_offline_mode(offline)
    result = search_and_rank_papers_and_repos(
        query=query,
        max_papers=max(1, min(int(max_papers), 25)),
        max_repos=max(1, min(int(max_repos), 25)),
        allow_network=allow_net,
        only_novel_enhancements=True,
    )
    return result


def convert_github_repo_for_oshoosi(
    repo_url: str,
    topic: str = "",
    output_dir: str | None = None,
    evolve: bool = False,
    evolve_mode: str = "hybrid",
    generations: int = 2,
    num_islands: int = 2,
    evolve_count: int = 1,
    use_ollama_llm: bool = False,
    verify_formal_gate: bool = False,
    run_formal_provers: bool = False,
    offline: bool | None = None,
) -> dict[str, Any]:
    """
    Converts a public GitHub repository into BOTH:
      1. A verified `# EVOLVE-BLOCK` Python module (optionally evolved via ShinkaEvolve+OpenEvolve), and
      2. OshoosiClaw production Rust defense code + tighten-only AST guard + Cedar policies.
    """
    canonical_url = validate_public_github_repo_ref(repo_url)
    allow_net = not _is_offline_mode(offline)
    py_bundle = synthesize_code_from_repo(
        canonical_url,
        topic=topic,
        use_llm=bool(use_ollama_llm),
        allow_network=allow_net,
        allow_local_path=False,
        output_dir=output_dir,
        verify_formal_provers=bool(run_formal_provers),
    )

    evolve_report: dict[str, Any] | None = None
    active_code = str(py_bundle.get("production_python_code", ""))
    repo_ctx = py_bundle.get("repo_context") or {}
    repo_meta = repo_ctx.get("repo") or {}
    slug_id = str(repo_meta.get("full_name") or "github_repo").replace("/", "_")

    if evolve and active_code:
        evolve_report = run_combined_shinka_openevolve(
            seed_python_code=active_code,
            arxiv_id=slug_id,
            mode=evolve_mode,
            generations=max(1, int(generations)),
            num_islands=max(1, int(num_islands)),
            evolve_count=max(1, int(evolve_count)),
            use_ollama_llm=bool(use_ollama_llm),
            allow_unsandboxed=True,
            verify_formal_gate=bool(verify_formal_gate),
            run_formal_provers=bool(run_formal_provers),
            show_progress=False,
        )
        champ = (evolve_report.get("champion_candidate") or {}).get("source_code")
        if champ:
            active_code = str(champ)

    synthetic_paper: dict[str, Any] = {
        "arxiv_id": slug_id,
        "title": str(repo_meta.get("description") or repo_meta.get("full_name") or canonical_url),
        "summary": str(repo_ctx.get("readme_excerpt") or repo_meta.get("description") or ""),
        "code_repo_url": canonical_url,
        "has_code_repo": True,
    }
    extractions, _ = extract_grounded_breakouts(synthetic_paper)
    rust_cedar_bundle = arxiv_paper2code_generator.synthesize_production_rust_and_cedar(
        synthetic_paper, extractions
    )

    return {
        "repo_url": canonical_url,
        "source_type": "github_repo",
        "repo_context": repo_ctx,
        "generated_python_code": py_bundle,
        "active_python_code": active_code,
        "evolution_report": evolve_report,
        "oshoosi_rust_and_cedar": rust_cedar_bundle,
        "printable_code_bundle_markdown": rust_cedar_bundle["printable_code_bundle_markdown"],
    }


def evolve_and_verify_oshoosi_defense(
    arxiv_id: str = "2608.15888",
    evolve_mode: str = "hybrid",
    generations: int = 2,
    num_islands: int = 2,
    evolve_count: int = 1,
    use_ollama_llm: bool = False,
    run_rl: bool = True,
    rl_cycles: int = 1,
    rl_budget: int = 6,
    verify_formal: bool = False,
    formal_backends: list[str] | None = None,
    output_dir: str | None = None,
) -> dict[str, Any]:
    """
    Runs the full OshoosiClaw Paper-to-Code pipeline on an arXiv paper:
    Specification -> Python synthesis -> ShinkaEvolve + OpenEvolve -> Dream-RSI / NextGen RL / DAPO
    -> optional Multi-Prover Lean 4/Lake formal verification -> Rust & Cedar policy synthesis.
    """
    clean_id = normalize_arxiv_id(arxiv_id)
    paper = fetch_paper_by_id(clean_id)
    if not paper:
        return {"error": f"Paper not found for arXiv ID: {clean_id}", "arxiv_id": clean_id}

    extractions, _ = extract_grounded_breakouts(paper)
    rank_info = compute_article_rank(paper, extractions)
    paper["code_repo_url"] = rank_info.get("code_repo_url", paper.get("code_repo_url", ""))
    spec = extract_paper_specification(paper, fetch_full_text=False)
    py_bundle = synthesize_production_python_code(
        paper=paper,
        extractions=extractions,
        output_dir=output_dir,
        spec=spec,
    )
    seed_code = str(py_bundle["production_python_code"])

    elites_dir = str((Path(output_dir) / "elites").resolve()) if output_dir else None
    evolve_res = run_combined_shinka_openevolve(
        seed_python_code=seed_code,
        arxiv_id=clean_id,
        mode=evolve_mode,
        generations=max(1, int(generations)),
        num_islands=max(1, int(num_islands)),
        evolve_count=max(1, int(evolve_count)),
        elites_dir=elites_dir,
        use_ollama_llm=bool(use_ollama_llm),
        allow_unsandboxed=True,
        verify_formal_gate=bool(verify_formal),
        run_formal_provers=bool(verify_formal),
        show_progress=False,
    )
    active_code = str((evolve_res.get("champion_candidate") or {}).get("source_code") or seed_code)

    rl_res: dict[str, Any] | None = None
    if run_rl:
        trace_dir = str((Path(output_dir) / "rl_traces").resolve()) if output_dir else None
        rl_res = run_nextgen_rl_rsi_optimization(
            seed_python_code=active_code,
            arxiv_id=clean_id,
            rl_cycles=max(1, int(rl_cycles)),
            rl_budget=max(3, int(rl_budget)),
            dream_candidates=8,
            benchmark_seeds=3,
            use_llm_dreaming=bool(use_ollama_llm),
            trace_pool_dir=trace_dir,
            show_progress=False,
            verify_formal_gate=bool(verify_formal),
            run_formal_provers=False,
        )
        rl_champ = (rl_res.get("champion_candidate") or {}).get("source_code")
        if rl_champ:
            active_code = str(rl_champ)

    formal_res: dict[str, Any] | None = None
    if verify_formal:
        formal_out = (Path(output_dir) / "formal").resolve() if output_dir else None
        formal_res = run_multi_ecosystem_verification(
            source_code=active_code,
            arxiv_id=clean_id,
            spec=spec,
            extractions=extractions,
            backends=formal_backends or ["lean4", "dafny"],
            output_dir=formal_out,
            allow_unsandboxed=True,
        )

    rust_cedar = arxiv_paper2code_generator.synthesize_production_rust_and_cedar(paper, extractions)
    return {
        "arxiv_id": clean_id,
        "title": paper["title"],
        "rank_score": rank_info["total_score"],
        "priority_tier": rank_info["priority_tier"],
        "evolve_report": {
            "mode": evolve_res.get("mode", evolve_mode),
            "baseline_fitness": (evolve_res.get("baseline_metrics") or {}).get("total_fitness"),
            "champion_fitness": ((evolve_res.get("champion_candidate") or {}).get("metrics") or {}).get("total_fitness"),
            "speedup_ratio": evolve_res.get("speedup_ratio"),
            "formal_champion_gate": evolve_res.get("formal_champion_gate"),
        },
        "rl_report": (
            {
                "nextgen_rl_enabled": rl_res.get("nextgen_rl_enabled"),
                "champion_fitness": (rl_res.get("champion_metrics") or {}).get("total_fitness"),
                "fitness_improvement_delta": rl_res.get("fitness_improvement_delta"),
                "speedup_ratio": rl_res.get("speedup_ratio"),
                "promoted_policy_id": (rl_res.get("promoted_policy") or {}).get("policy_id"),
            }
            if rl_res is not None
            else None
        ),
        "formal_verification": formal_res,
        "active_python_code": active_code,
        "oshoosi_rust_and_cedar": rust_cedar,
        "printable_code_bundle_markdown": rust_cedar["printable_code_bundle_markdown"],
    }


def run_oshoosi_topic_autoresearch(
    topic: str = "LLM agent sandbox escape breakout",
    arxiv_id: str | None = None,
    repo_url: str | None = None,
    max_iterations: int = 2,
    budget_seconds: float = 45.0,
    output_dir: str | None = None,
    evolve_mode: str = "hybrid",
    evolve_generations: int = 1,
    enable_dream_rsi: bool = True,
    enable_nextgen_rl: bool = True,
    enable_rlvr_dapo: bool = True,
    run_provers: bool = False,
    use_llm: bool = False,
    offline: bool | None = None,
) -> dict[str, Any]:
    """
    Runs the full fixed-budget topic autoresearch ratchet (`run_topic_autoresearch_pipeline`)
    wired to ShinkaEvolve, OpenEvolve, Dream-RSI, NextGen RL, RLVR-DAPO, and Lean 4/Lake,
    plus synthesizes OshoosiClaw Rust & Cedar defense bundles for the top discovered target.
    """
    validated_repo: str | None = None
    if repo_url and repo_url.strip():
        validated_repo = validate_public_github_repo_ref(repo_url)

    allow_net = not _is_offline_mode(offline)
    program_md = REPO_ROOT / "python" / "AUTORESEARCH_PROGRAM.md"
    result = run_topic_autoresearch_pipeline(
        topic=topic,
        arxiv_id=arxiv_id,
        repo_url=validated_repo,
        max_iterations=max(0, int(max_iterations)),
        budget_seconds=float(budget_seconds),
        program_path=program_md if program_md.is_file() else None,
        evolve_generations=max(1, int(evolve_generations)),
        evolve_mode=evolve_mode,
        enable_dream_rsi=bool(enable_dream_rsi),
        enable_nextgen_rl=bool(enable_nextgen_rl),
        enable_rlvr_dapo=bool(enable_rlvr_dapo),
        run_provers=bool(run_provers),
        allow_network=allow_net,
        allow_local_repo_path=False,
        use_llm=bool(use_llm),
        allow_unsandboxed=True,
        output_dir=output_dir or str((REPO_ROOT / "python" / "generated" / "oshoosi_autoresearch").resolve()),
        num_islands=1,
    )

    papers = result.get("discovered_papers") or []
    rust_cedar_bundle: dict[str, Any] | None = None
    if papers:
        top_paper = dict(papers[0])
        exts = top_paper.get("extractions")
        if not isinstance(exts, list):
            exts, _ = extract_grounded_breakouts(top_paper)
        rust_cedar_bundle = arxiv_paper2code_generator.synthesize_production_rust_and_cedar(top_paper, exts)

    return {
        "autoresearch_result": result,
        "oshoosi_rust_and_cedar": rust_cedar_bundle,
    }
