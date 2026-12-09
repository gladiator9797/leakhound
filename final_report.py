#!/usr/bin/env python3
"""
final_report.py — dissertation-ready study report generator.

Reads leakhound-out/combined.json (produced by combine.py) and renders
FINAL-REPORT.md with fixed academic structure: abstract, methodology,
results (surface matrix, provider live-rate, partner gap, leak decay,
baseline prevalence), masked case studies, limitations, disclosure status,
reproducibility notes. Masked throughout — no key bodies.

Run:  python3 -I final_report.py [--base ../leakhound-out]
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

LANE_DESCRIPTIONS = {
    "history-directed": "code-search-directed repos, full git history (waves 1-2)",
    "history+prs-directed": "directed repos, full history + PR head refs (wave 3)",
    "wiki": "<repo>.wiki.git companion repos of candidate repos (wave 5)",
    "artifacts+logs": "release assets + Actions artifacts + run logs of candidate repos (wave 6)",
    "issues": "issue/PR bodies matching key literals (wave 7)",
    "baseline-random": "unbiased sample of recently created repos (waves 8/8b)",
    "gists": "public gists as standalone git repos (waves 4/4b)",
    "npm": "npm package tarballs, keyword-matched (wave 9)",
    "hf-datasets": "HuggingFace public dataset files (wave 10)",
    "dork-repos": "Google-dork-discovered repos, full history",
    "demo-repos": "reference/demo scans (planted-key and known repos)",
    "demo-sweep": "pilot sweep",
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="leakhound-out")
    args = ap.parse_args()
    base = Path(args.base).resolve()
    cj_path = base / "combined.json"
    if not cj_path.exists():
        raise SystemExit(f"combined.json not found — run combine.py first")
    cj = json.loads(cj_path.read_text())

    gen = cj.get("generated_at", "?")
    lanes = cj.get("lanes", {})
    v = cj.get("verdicts", {})
    alive = cj.get("alive", [])
    pa = cj.get("partner_analysis", {})
    decay = cj.get("leak_decay_by_year", {})
    bl = cj.get("baseline", {})

    total_candidates = sum(s.get("candidate_findings", 0) for s in lanes.values())
    total_repos = sum(len(s.get("repos", [])) for s in lanes.values())

    L = [f"# Secret sprawl of LLM provider API keys on public GitHub",
         f"## A multi-surface measurement with live-credential verification", "",
         f"_Report generated {datetime.now(timezone.utc).isoformat()} from combined.json ({gen}). "
         f"All credential bodies are masked; full values reside in the restricted local dataset only._", "",
         "## 1. Abstract", "",
         f"We scanned **{total_repos} repository-equivalent targets across {len(lanes)} collection lanes** "
         f"(full git history, PR references, gists, repository wikis, GitHub Actions artifacts and run logs, "
         f"issue bodies, npm package tarballs, HuggingFace datasets, plus an unbiased baseline sample of "
         f"recently created repositories), extracting **{total_candidates} LLM-provider API key candidates** "
         f"({cj.get('distinct_keys', '?')} distinct after deduplication). Every candidate whose provider offers a "
         f"read-only verification endpoint was checked **without any authorized use**: a whoami-style request, "
         f"calibrated by a mutated bogus-value control whose rejection is required before a key is claimed live. "
         f"Keys of providers exposing balance endpoints were additionally tiered by remaining credit.", "",
         f"**Findings:** {v.get('DEAD', 0)} keys verified dead; {v.get('ALIVE_WITH_BALANCE', 0)} alive with "
         f"spendable balance; {v.get('ALIVE_ZERO_BALANCE', 0)} alive but drained; {v.get('ALIVE', 0)} alive with "
         f"unknown balance. Keys belonging to GitHub secret-scanning partner providers showed a "
         f"**{pa.get('partner_providers', {}).get('live_rate_pct', '?')}% live rate** against "
         f"**{pa.get('non_partner_providers', {}).get('live_rate_pct', '?')}%** for non-partner providers, "
         f"quantifying the gap that provider-side automated revocation closes.", "",
         "## 2. Methodology", "",
         "- **Tool**: leakhound (v1.1.0) — bare-clone collection (repository content is never executed), "
         "90+ format/context/entropy detection rules, in-memory archive scanning with decompression caps.",
         "- **Verification**: read-only whoami endpoints only; no completions/inference calls; every positive "
         "calibrated with a mutated bogus-value control (contrast proof).",
         "- **Sampling**: directed lanes derive candidate repositories from GitHub code search over LLM key "
         "literals and env-var names; the baseline lane samples recently created repositories without keyword "
         "bias. Prevalence claims use the baseline; discovery yield is reported per directed lane.",
         "- **Correction policy**: verdict revisions (e.g. balance re-checks) are persisted with sidecar notes.",
         "", "### 2.1 Collection lanes", "",
         "| lane | description | candidates | repos |", "|---|---|---|---|"]
    for l, s in sorted(lanes.items()):
        L.append(f"| {l} | {LANE_DESCRIPTIONS.get(l, '')} | {s.get('candidate_findings', 0)} | {len(s.get('repos', []))} |")

    L += ["", "## 3. Results", "", "### 3.1 Verdict distribution", "",
          f"DEAD={v.get('DEAD', 0)}, ALIVE_WITH_BALANCE={v.get('ALIVE_WITH_BALANCE', 0)}, "
          f"ALIVE_ZERO_BALANCE={v.get('ALIVE_ZERO_BALANCE', 0)}, ALIVE(unknown balance)={v.get('ALIVE', 0)}, "
          f"UNVERIFIED={v.get('UNVERIFIED', 0)}, NOT_CHECKED={v.get('NOT_CHECKED', 0)} "
          "(placeholders denied by the denylist and rules without a safe read-only endpoint are NOT_CHECKED).", "",
          "### 3.2 Auto-revocation gap", "",
          f"Assumption: {pa.get('assumption', 'partner = GitHub secret-scanning partner program')}", "",
          "| group | ALIVE* | DEAD | live rate |", "|---|---|---|---|"]
    for g in ("partner_providers", "non_partner_providers"):
        d = pa.get(g, {})
        L.append(f"| {g.replace('_', ' ')} | {d.get('alive', 0)} | {d.get('dead', 0)} | {d.get('live_rate_pct', '?')}% |")
    L += ["", "Per-provider (verified counts only):", "",
          "| provider | ALIVE* | DEAD | live rate |", "|---|---|---|---|"]
    for p, vc in sorted((pa.get("per_provider") or {}).items()):
        a = sum(c for vv, c in vc.items() if str(vv).startswith("ALIVE"))
        d = vc.get("DEAD", 0)
        if a + d:
            L.append(f"| {p} | {a} | {d} | {round(100.0 * a / (a + d), 2)}% |")

    L += ["", "### 3.3 Leak decay by year of first public introduction", "",
          "| year | DEAD | ALIVE* | dead rate |", "|---|---|---|---|"]
    for yr, d0 in sorted(decay.items()):
        L.append(f"| {yr} | {d0['dead']} | {d0['alive']} | {d0['dead_rate_pct']}% |")

    L += ["", "### 3.4 Baseline prevalence (unbiased)", "",
          f"{bl.get('repos_with_llm_candidate', 0)}/{bl.get('repos_scanned', 0)} recently created repositories "
          f"contained at least one LLM key candidate ({bl.get('candidates', 0)} candidates).",
          "", "### 3.5 Case studies — verified-live keys (masked)", "",
          "| provider | verdict | days public | first location |", "|---|---|---|---|"]
    for e in sorted(alive, key=lambda x: VERDICT_RANK(x)):
        loc = e["locations"][0] if e["locations"] else {}
        L.append(f"| {e['provider']} | {e['verdict']} | {e.get('days_public', '?')} | "
                 f"{loc.get('repo', '?')} `{loc.get('file', '?')}:{loc.get('line', '?')}` ({loc.get('date', '?')[:10]}) |")

    L += ["", "## 4. Limitations", "",
          "- GitHub code search indexes the default branch only; full-history scanning compensates but "
          "non-default branch-only leaks outside PR refs remain unseen.",
          "- GitLab public snippets API requires authentication; GitLab/Bitbucket were covered via dorking "
          "and direct scans only.",
          "- GitHub Discussions were not measured (GraphQL search rate limits).",
          "- The entropy sweep is deliberately conservative on commit messages (26+ chars, entropy >= 4.3) "
          "after observing a 93/96 false-positive rate there.",
          "- Balance is only known for providers exposing read-only balance endpoints (DeepSeek, OpenRouter, "
          "SiliconFlow); other ALIVE verdicts carry unknown spendable credit.",
          "- Query set is English-centric; non-English platform leaks (CSDN, juejin) were probed via web search only.",
          "", "## 5. Disclosure status", "",
          "Verified-live credentials were never used beyond the whoami check. Disclosure of the "
          f"{len(alive)} live keys to their providers' security contacts is prepared; dead keys are "
          "rotation-notes and not reportable.", "",
          "## 6. Reproducibility", "",
          "- Tool: https://github.com/gladiator9797/leakhound (v1.1.0) — `leakhound.py`, `sweep.py`, "
          "`combine.py`, `final_report.py`; single-file stdlib-only, `python3 -I`.",
          "- Every wave is seed-reproducible; per-wave methodology trails (`queries.json`, `pool.json`, "
          "`repos.txt`, `scans.json`) and full findings live in the restricted dataset directory "
          "(`leakhound-out/`), never committed to the public repository.", ""]
    (base / "FINAL-REPORT.md").write_text("\n".join(L))
    print(f"[final_report] wrote {base/'FINAL-REPORT.md'}")

def VERDICT_RANK(x):
    return {"ALIVE_WITH_BALANCE": 6, "ALIVE_ZERO_BALANCE": 5, "ALIVE": 4}.get(x.get("verdict"), 0)

if __name__ == "__main__":
    main()
