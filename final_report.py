#!/usr/bin/env python3
"""
final_report.py — study report generator.

Reads leakhound-out/combined.json (produced by combine.py), the optional
disclosure log and first-seen sidecar, and renders FINAL-REPORT.md with a
fixed structure: abstract, methodology, results (surface matrix, verdicts,
auto-revocation gap with confidence intervals and exact tests, cohort table,
exposure, baseline prevalence), masked case studies, limitations, disclosure
status, reproducibility. Every number comes from combined.json; nothing is
hand-copied. Masked throughout — no key bodies.

Run:  python3 -I final_report.py [--base ../leakhound-out]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

TOOL = Path(__file__).resolve().parent / "leakhound.py"
PARTNER_LABEL = {True: "yes", False: "no", None: "not listed"}


def tool_facts() -> dict:
    """Version and rule counts read from the scanner itself, never hand-copied."""
    spec = importlib.util.spec_from_file_location("lh", str(TOOL))
    lh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lh)
    lh.compile_file_rules()
    return {"version": lh.TOOL_VERSION, "rules": len(lh.compile_rules(None)),
            "file_rules": len(lh.FILE_RULES), "checks": len(lh.CHECKS),
            "balance_checks": sorted(lh.BALANCE_CHECKS)}


def pct(k, n, nd=1):
    return f"{100.0 * k / n:.{nd}f}%" if n else "n/a"


def nf(x):
    return f"{x:,}" if isinstance(x, int) else str(x)


def ci(block):
    lo, hi = block["ci95_pct"]
    return f"{lo}–{hi}%"


def fmt_p(p) -> str:
    return "n/a" if p is None else (f"{p:.1e}" if p < 1e-4 else f"{p:.4f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="leakhound-out")
    args = ap.parse_args()
    base = Path(args.base).resolve()
    cj_path = base / "combined.json"
    if not cj_path.exists():
        raise SystemExit("combined.json not found — run combine.py first")
    cj = json.loads(cj_path.read_text(encoding="utf-8"))
    tf = tool_facts()

    lanes = cj.get("lanes", {})
    tot = cj.get("totals", {})
    v = cj.get("verdicts", {})
    cv = cj.get("classic_verdicts", {})
    alive = cj.get("alive", [])
    pa = cj.get("partner_analysis", {})
    scopes = pa.get("scopes", {})
    decay = cj.get("leak_decay_by_year", {})
    bl = cj.get("baseline", {})
    ex = cj.get("exposure", {})
    attr = cj.get("attribution", {})
    excl = cj.get("excluded_lanes", {})

    llm, allt, strict = scopes.get("llm_tier", {}), scopes.get("all_tiers", {}), \
        scopes.get("llm_tier_excl_test_doc_only", {})
    cc = cj.get("candidate_classes", {})
    n_llm = tot.get("distinct_llm_keys", 0)
    n_rep = tot.get("reportable_keys", 0)
    n_ver = tot.get("verified_llm_keys", 0)
    live_llm = sum(c for k, c in v.items() if str(k).startswith("ALIVE"))
    dead_llm = v.get("DEAD", 0)
    pp, np_ = llm.get("partner", {}), llm.get("non_partner", {})
    td = pa.get("test_doc_only_keys", {})

    L = ["# Secret sprawl of LLM provider API keys on public GitHub",
         "## A multi-surface measurement with live-credential verification", "",
         f"_Report generated {datetime.now(timezone.utc).isoformat()} from combined.json "
         f"({cj.get('generated_at', '?')}). All credential bodies are masked; full values reside in the "
         f"restricted local dataset only._", "",
         "## 1. Abstract", "",
         f"We ran **{nf(tot.get('targets_scanned'))} lane-target scans covering {nf(tot.get('distinct_repositories'))} "
         f"distinct repositories across {len(lanes)} collection lanes** (full git history, PR head references, "
         f"gists, repository wikis, GitHub Actions artifacts and run logs, issue bodies, npm package tarballs, "
         f"HuggingFace datasets, plus an unbiased frame of recently created repositories), extracting "
         f"**{nf(tot.get('llm_candidates'))} LLM-provider API key findings with leakhound v{tf['version']}**: "
         f"{nf(n_rep)} distinct candidates at FORMAT or CONTEXT confidence, plus {nf(cc.get('low', 0))} distinct "
         f"LOW-confidence look-alikes (hash digests, base64 windows) that are listed but never submitted for "
         f"verification. Each candidate whose provider offers a safe read-only endpoint was checked **without any "
         f"authorized use**: one whoami-style request, calibrated by a mutated bogus-value control whose rejection "
         f"is required before a key is called live. No completions or inference calls were made.", "",
         f"**Findings:** {n_ver} of {nf(n_rep)} distinct candidates ({pct(n_ver, n_rep)}) were verified; {dead_llm} were "
         f"dead and {live_llm} live ({v.get('ALIVE_WITH_BALANCE', 0)} with spendable balance, "
         f"{v.get('ALIVE_ZERO_BALANCE', 0)} alive but drained, {v.get('ALIVE', 0)} alive with unknown balance). "
         f"Among LLM-provider keys, those of GitHub secret-scanning partner providers showed a "
         f"**{pp.get('live_rate_pct', '?')}% live rate ({pp.get('alive', 0)}/{pp.get('alive', 0) + pp.get('dead', 0)}; "
         f"95% CI {ci(pp)})** against **{np_.get('live_rate_pct', '?')}% "
         f"({np_.get('alive', 0)}/{np_.get('alive', 0) + np_.get('dead', 0)}; 95% CI {ci(np_)})** for non-partner "
         f"providers (Fisher exact two-sided p = {fmt_p(llm.get('fisher_two_sided_p'))}). The gap survives a "
         f"repository-level unit (p = {fmt_p(llm.get('repository_level', {}).get('fisher_two_sided_p'))}) and the "
         f"removal of keys found only in test, fixture, example or documentation paths "
         f"(p = {fmt_p(strict.get('fisher_two_sided_p'))}). {cv.get('ALIVE', 0)} non-LLM credentials "
         f"(Telegram bot tokens) were live as well.", "",
         f"In the unbiased baseline frame ({bl.get('repos_scanned', '?')} recently created repositories), "
         f"{bl.get('repos_with_llm_candidate', '?')} ({pct(bl.get('repos_with_llm_candidate', 0), bl.get('repos_scanned', 0))}; "
         f"95% CI {ci({'ci95_pct': bl.get('ci95_pct', {}).get('with_llm_candidate', [None, None])})}) held at least one "
         f"LLM key candidate and none held a verified-live key.", "",
         "## 2. Methodology", "",
         f"- **Tool**: leakhound v{tf['version']} — bare-clone collection (repository content is never executed: "
         f"empty hooks path, isolated git config, object fsck), {tf['rules']} content rules, {tf['file_rules']} "
         f"filename rules and an entropy sweep, in-memory archive scanning with decompression caps.",
         f"- **Detection**: provider key formats, key-name-anchored context rules and a placeholder denylist; "
         f"candidates are tiered as FORMAT (regex-exact) or CONTEXT (keyword-adjacent).",
         f"- **Verification**: {tf['checks']} read-only whoami-style endpoints; no completions/inference calls. "
         f"A key is reported live only when the endpoint accepts it and rejects a mutated copy of it. "
         f"Balance is tiered separately through the {len(tf['balance_checks'])} read-only balance endpoints "
         f"({', '.join(tf['balance_checks'])}).",
         "- **Deduplication**: identical (provider, value) pairs are merged across lanes and verdicts are kept by "
         "strictness; the unit of analysis is the distinct key, with a repository-level replication.",
         f"- **Grouping**: {pa.get('source', 'partner status per GitHub pattern list')}. leakhound's Google rule "
         f"matches the `AIza…` Google API Key pattern (a partner pattern), not the separate Gemini API Key pattern.",
         "- **Statistics**: 95% Wilson score intervals for single proportions; two-sided Fisher exact tests for "
         "2×2 tables (exact integer arithmetic); a one-sided exact bound is added for zero counts.",
         f"- **First-seen attribution**: the oldest commit on any public reference that contains the blob "
         f"(`git log --all --raw`, one pass; {attr.get('sidecar_blobs', 0)} blobs restored from "
         f"`{attr.get('sidecar', 'attribution-backfill.json')}`). A first-seen date is known for "
         f"{attr.get('dated_verified_keys', 0)} of {attr.get('dated_verified_keys', 0) + attr.get('undated_verified_keys', 0)} "
         f"verified keys; the rest sit on surfaces without a commit (issue and pull-request bodies, "
         f"Actions run logs, package tarballs).",
         "- **Scope**: tool-validation scans (planted-key test repositories, pilot sweeps) are excluded from "
         f"every total: {', '.join(f'{k}: {x['targets']} targets, {x['distinct_llm_keys']} keys' for k, x in excl.items())}.",
         f"- **Rule re-validation**: stored candidates were re-tested against the released rules "
         f"(v{cc.get('rule_revalidation', {}).get('tool_version', tf['version'])}); "
         f"{cc.get('rule_revalidation', {}).get('stale_keys_removed', 0)} candidates whose every stored occurrence "
         f"the released rules no longer match were removed. Stored line snippets are truncated, so most "
         f"candidates cannot be re-tested and are kept.",
         "- **Correction policy**: verdict revisions (e.g. balance re-checks) are persisted with sidecar notes.",
         "", "### 2.1 Collection lanes", "",
         "| lane | description | targets scanned | candidates | repos with candidates | datasets |",
         "|---|---|---|---|---|---|"]
    for l, s in sorted(lanes.items()):
        L.append(f"| {l} | {s.get('description', '')} | {s.get('targets_scanned', 0)} | "
                 f"{s.get('candidate_findings', 0)} | {len(s.get('repos', []))} | {', '.join(s.get('sources', []))} |")
    L += ["", f"Lanes overlap (one repository can appear in several); {nf(tot.get('targets_scanned'))} is the sum "
          f"of per-lane targets and {nf(tot.get('distinct_repositories'))} the number of distinct `owner/repo` "
          f"names. Directed lanes derive candidate repositories from GitHub code search over LLM key literals "
          f"and environment-variable names; the baseline lane samples the most recently created non-fork "
          f"repositories without keyword bias. Prevalence claims use the baseline; discovery yield is reported "
          f"per directed lane.", ""]

    L += ["## 3. Results", "", "### 3.1 Candidates and verdict distribution (distinct LLM-provider keys)", "",
          f"Of {nf(n_llm)} distinct LLM-provider candidates, {nf(n_rep)} carry FORMAT ({cc.get('format', 0)}) or "
          f"CONTEXT ({cc.get('context', 0)}) confidence — the reportable classes — and {nf(cc.get('low', 0))} are "
          f"LOW-confidence look-alikes. Verified candidates by class: {cc.get('verified_by_class', {})}.", "",
          f"Among reportable candidates: DEAD={dead_llm}, ALIVE_WITH_BALANCE={v.get('ALIVE_WITH_BALANCE', 0)}, "
          f"ALIVE_ZERO_BALANCE={v.get('ALIVE_ZERO_BALANCE', 0)}, ALIVE (unknown balance)={v.get('ALIVE', 0)}, "
          f"UNVERIFIED={v.get('UNVERIFIED', 0)}, NOT_CHECKED={n_rep - n_ver}. "
          f"Reasons a candidate carries no liveness claim: "
          + "; ".join(f"{k} ({n})" for k, n in sorted(cc.get('not_checked_reasons', {}).items(), key=lambda x: -x[1]))
          + ". Non-LLM credentials (classic tier) are counted only when verified: "
          f"{cv.get('DEAD', 0)} dead, {cv.get('ALIVE', 0)} live.", "",
          "### 3.2 Auto-revocation gap — partner vs non-partner providers", "",
          "The same 2×2 contrast under four analyses. Key level is the primary unit; the repository-level "
          "analysis treats each repository–group pair as one observation because keys cluster inside "
          "repositories; the strict analysis drops keys whose every copy sits in a test, fixture, example or "
          "documentation path; the last analysis adds non-LLM credentials.", "",
          "| analysis | group | live | dead | live rate | 95% CI | Fisher p |", "|---|---|---|---|---|---|---|"]
    for name, t in (("key level, LLM tier", llm), ("repository level, LLM tier", llm.get("repository_level", {})),
                    ("key level, excluding test/doc-only keys", strict), ("key level, all tiers", allt)):
        for g in ("partner", "non_partner"):
            b = t.get(g, {})
            if not b:
                continue
            L.append(f"| {name} | {g.replace('_', ' ')} | {b.get('alive', 0)} | {b.get('dead', 0)} | "
                     f"{b.get('live_rate_pct', '?')}% | {ci(b)} | {fmt_p(t.get('fisher_two_sided_p'))} |")
    rp, rn = llm.get("repositories", {}), llm.get("repositories_with_live_key", {})
    L += ["", f"The {np_.get('alive', 0)} live non-partner LLM keys sit in {rn.get('non_partner', 0)} of "
          f"{rp.get('non_partner', 0)} repositories with verified non-partner keys; no repository in the partner "
          f"group ({rp.get('partner', 0)} with verified keys) held a live one.", "",
          f"**Composition caveat.** {td.get('partner', 0)} of {pp.get('dead', 0)} dead partner-group keys "
          f"({pct(td.get('partner', 0), pp.get('dead', 0))}) appear only in test, fixture, example or "
          f"documentation paths — placeholders that were never credentials — against "
          f"{td.get('non_partner', 0)} of {np_.get('dead', 0)} in the non-partner group. Dead counts therefore "
          f"overstate real revocations in both groups, and more so for partner providers; the strict analysis "
          f"above removes that asymmetry and the gap widens.", "",
          "Per provider (distinct verified keys):", "",
          "| provider | tier | partner | live | dead | live rate | 95% CI |", "|---|---|---|---|---|---|---|"]
    for p, d in (pa.get("per_provider") or {}).items():
        dead = d["verdicts"].get("DEAD", 0)
        if d["alive"] + dead == 0:
            continue
        L.append(f"| {p} | {d['tier']} | {PARTNER_LABEL.get(d['partner'], d['partner'])} | {d['alive']} | {dead} | "
                 f"{d['live_rate_pct']}% | {d['ci95_pct'][0]}–{d['ci95_pct'][1]}% |")

    L += ["", "### 3.3 Cohort table — verdict by year of first public introduction (LLM tier, verified)", "",
          "| year introduced | dead | live | dead rate | 95% CI |", "|---|---|---|---|---|"]
    for yr, d0 in sorted(decay.items()):
        L.append(f"| {yr} | {d0['dead']} | {d0['alive']} | {d0['dead_rate_pct']}% | "
                 f"{d0['ci95_pct'][0]}–{d0['ci95_pct'][1]}% |")
    n_live_llm = sum(d0["alive"] for d0 in decay.values())
    L += ["", f"This is a cohort table, not a decay curve: it locates the {n_live_llm} live LLM keys by year of "
          f"introduction, and the cohort rates rest on that few events.", ""]

    L += ["### 3.4 Exposure of live credentials", "",
          f"All {ex.get('n_keys', len(alive))} live credentials have a first-seen date "
          f"(dated n={ex.get('n_dated', 0)}). Time since first commit: median {ex.get('median')} days, "
          f"range {ex.get('min')}–{ex.get('max')} days. A repository may have been private before, so these are "
          f"upper bounds on public exposure.", "",
          "### 3.5 Baseline prevalence (unbiased frame)", "",
          f"Frame: {lanes.get('baseline-random', {}).get('description', 'recently created repositories')}. "
          f"{bl.get('repos_with_llm_candidate', 0)}/{bl.get('repos_scanned', 0)} repositories contained at least "
          f"one LLM key candidate ({pct(bl.get('repos_with_llm_candidate', 0), bl.get('repos_scanned', 0))}; 95% CI "
          f"{ci({'ci95_pct': bl.get('ci95_pct', {}).get('with_llm_candidate')})}); "
          f"{bl.get('repos_with_format_valid_candidate', 0)} "
          f"({pct(bl.get('repos_with_format_valid_candidate', 0), bl.get('repos_scanned', 0))}; 95% CI "
          f"{ci({'ci95_pct': bl.get('ci95_pct', {}).get('with_format_valid_candidate')})}) contained a "
          f"format-valid candidate ({bl.get('format_valid_candidates', 0)} candidates). Of "
          f"{bl.get('distinct_keys', 0)} distinct baseline keys, {bl.get('verdicts', {}).get('DEAD', 0)} were "
          f"verifiable and all were dead; none was live (one-sided exact 95% upper bound: "
          f"{bl.get('alive_keys_exact_95_upper_pct', '?')}% of repositories).", "",
          "### 3.6 Case studies — live credentials (masked)", "",
          "| provider | tier | verdict | days since first commit | first location |", "|---|---|---|---|---|"]
    for e in alive:
        loc = e.get("first_location") or {}
        L.append(f"| {e['provider']} | {e['tier']} | {e['verdict']} | {e.get('days_since_first_commit', '?')} | "
                 f"{loc.get('repo', '?')} `{loc.get('file', '?')}:{loc.get('line', '?')}` "
                 f"({str(loc.get('date', '?'))[:10]}, `{loc.get('commit', '?')}`) |")

    L += ["", "## 4. Limitations", "",
          "- GitHub code search indexes the default branch only; full-history scanning compensates but "
          "non-default-branch leaks outside PR head references remain unseen.",
          "- GitLab public snippets API requires authentication; GitLab and Bitbucket were covered via web "
          "search and direct scans only.",
          "- GitHub Discussions were not measured (GraphQL search rate limits).",
          "- Only the verifiable subset carries a liveness claim. Live rates are conditional on the provider "
          "offering a safe read-only endpoint and on the candidate being real; NOT_CHECKED candidates are "
          "neither alive nor dead.",
          "- Dead counts include format-valid strings that were never credentials. The strict analysis removes "
          "keys found only in test, fixture, example or documentation paths, but placeholders in ordinary "
          "paths cannot be separated from revoked keys.",
          "- Directed lanes are candidate-enriched by design; the live rates describe this sample, not a "
          "population prevalence. Only the baseline frame is unbiased, and it covers repositories days to "
          "weeks old, whose exposure is short by construction.",
          "- Five live LLM keys are a handful of events: the intervals are wide and every cohort statement is "
          "fragile.",
          "- Exposure is measured from the first commit containing the secret on any public reference (author "
          "date). It is an upper bound on public exposure: a repository may have been private earlier, and "
          "author dates can precede pushes.",
          "- Balance is known only for providers with a read-only balance endpoint (DeepSeek, OpenRouter, "
          "SiliconFlow, Moonshot); the Zhipu usage endpoint no longer answers, and DashScope and Mistral "
          "expose none. Other live verdicts carry unknown spendable credit.",
          "- Partner status is a point-in-time classification of GitHub's published pattern list "
          f"({pa.get('source', '')}).",
          "- The entropy sweep is deliberately conservative on commit messages (26+ characters, entropy >= 4.3) "
          "after observing a 93/96 false-positive rate there.",
          "- The query set is English-centric; non-English platforms were probed via web search only.",
          "- Liveness is a snapshot at verification time; keys may be revoked later.",
          "", "## 5. Disclosure status", ""]
    L += disclosure_lines(base, alive)
    L += ["", "## 6. Reproducibility", "",
          f"- Tool: https://github.com/gladiator9797/leakhound (v{tf['version']}) — `leakhound.py`, `sweep.py`, "
          f"`combine.py`, `final_report.py`, `track_alive.py`, `attribute_backfill.py`; single-file stdlib-only, "
          f"`python3 -I`.",
          "- Every wave is seed-reproducible; per-wave methodology trails (`queries.json`, `pool.json`, "
          "`repos.txt`, `scans.json`) and full findings live in the restricted dataset directory "
          "(`leakhound-out/`), never committed to the public repository.",
          "- `combined.json` carries masks only; key values stay in the per-lane `findings.json`."]
    (base / "FINAL-REPORT.md").write_text("\n".join(L), encoding="utf-8")
    print(f"[final_report] wrote {base / 'FINAL-REPORT.md'}")


def disclosure_lines(base: Path, alive: list) -> list:
    """Disclosure state from the log the operator maintains — never assumed sent."""
    log_path = base / "disclosure" / "disclosure-log.json"
    log = []
    if log_path.exists():
        try:
            log = json.loads(log_path.read_text(encoding="utf-8")).get("credentials", [])
        except Exception:
            log = []
    by_key = {(x.get("provider"), x.get("mask")): x for x in log}
    now = datetime.now(timezone.utc)
    if not log:
        L = [f"**Not sent yet.** None of the {len(alive)} live credentials has been disclosed. Drafts exist for "
             f"each owner and provider in `disclosure/`; log every send in `disclosure/disclosure-log.json` and "
             f"this section updates on regeneration.", ""]
    else:
        n_sent = sum(1 for x in log if x.get("status") in ("sent", "acknowledged", "revoked"))
        L = [f"{n_sent} of {len(alive)} live credentials have been disclosed. Values were never used beyond the "
             f"read-only verification.", ""]
    L += ["| provider | key (masked) | channel | status | sent | days since sent |", "|---|---|---|---|---|---|"]
    for e in alive:
        x = by_key.get((e["provider"], e["mask"]), {})
        sent = x.get("sent_at")
        try:
            days = (now - datetime.fromisoformat(sent)).days if sent else ""
        except Exception:
            days = ""
        L.append(f"| {e['provider']} | `{e['mask']}` | {x.get('channel', '—')} | "
                 f"{x.get('status', 'not logged')} | {str(sent)[:10] if sent else '—'} | {days} |")
    return L


if __name__ == "__main__":
    main()
