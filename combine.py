#!/usr/bin/env python3
"""
combine.py — aggregate ALL leakhound lanes into the final research report.

Merges every findings.json under leakhound-out/ (all waves, gists, wikis,
artifacts, issues, npm, baseline, dork batches), deduplicates identical
(provider, value) pairs across lanes, resolves verdicts by strictness, and
emits the masked COMBINED-SUMMARY.md + combined.json for the dissertation.

Run anytime:  python3 -I combine.py [--base /path/to/leakhound-out]
"""

from __future__ import annotations

import argparse
import sys
import glob
import json
import os
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

LANE_OF = {
    "wave1": "history-directed", "wave2": "history-directed",
    "wave3": "history+prs-directed", "wave5-wiki": "wiki",
    "wave6-artifacts": "artifacts+logs", "wave7-issues": "issues",
    "wave8-baseline": "baseline-random", "wave9-npm": "npm",
    "wave10-hf": "hf-datasets", "wave4b-gists": "gists",
    "wave4b-gists-deep": "gists", "wave8b-baseline": "baseline-random",
    "wave8b-baseline-deep": "baseline-random",
    "wave11-baseline": "baseline-random", "wave11b-baseline": "baseline-random",
}

VERDICT_RANK = {
    "ALIVE_WITH_BALANCE": 6, "ALIVE_ZERO_BALANCE": 5, "ALIVE": 4,
    "DEAD": 3, "UNVERIFIED": 2, "NOT_CHECKED": 1,
}


def mask(v: str) -> str:
    return (v[:6] + "…" + v[-4:]) if len(v) > 12 else v[:2] + "…"


def lane_of(path: str) -> str:
    parts = path.replace("\\", "/").split("/")
    for i, p in enumerate(parts):
        if p == "leakhound-out" and i + 1 < len(parts):
            nxt = parts[i + 1]
            if nxt in LANE_OF:
                return LANE_OF[nxt]
            if nxt.startswith("sweep"):
                return "demo-sweep"
            if nxt in ("dork", "dork2"):
                return "dork-repos"
            return "demo-repos"
    return "unknown"


def load_all(base: Path):
    """Yield (lane, repo_label, data) for every findings.json under base."""
    patterns = [str(base / "*" / "findings.json"), str(base / "*" / "*" / "findings.json")]
    seen = set()
    for pat in patterns:
        for fj in sorted(glob.glob(pat)):
            if fj in seen:
                continue
            seen.add(fj)
            try:
                data = json.loads(open(fj, encoding="utf-8").read())
            except Exception:
                continue
            lane = lane_of(fj)
            repo = data.get("target", {}).get("url", fj)
            if "github.com/" in repo and "gist" not in repo:
                repo = repo.split("github.com/")[1].replace(".git", "")
            yield lane, repo, data



def export_csv(base: Path, lanes, keys_list, alive, pa, decay, bl):
    """Dissertation-ready tables as CSVs (import directly into LaTeX/Excel)."""
    import csv
    tdir = base / "tables"
    tdir.mkdir(exist_ok=True)
    with open(tdir / "table1_surface_matrix.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["lane", "candidates", "repos", "files"])
        for l, s in sorted(lanes.items()):
            w.writerow([l, s.get("candidate_findings", 0), len(s.get("repos", [])), s.get("files_with_findings", 0)])
    with open(tdir / "table2_verdicts.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["lane"] + [v for v, _ in sorted(VERDICT_RANK.items(), key=lambda x: -x[1])])
        for l, s in sorted(lanes.items()):
            w.writerow([l] + [s.get("verdicts", {}).get(v, 0) for v, _ in sorted(VERDICT_RANK.items(), key=lambda x: -x[1])])
    with open(tdir / "table3_provider_liverate.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["provider", "alive", "dead", "live_rate_pct"])
        for p, vc in sorted((pa.get("per_provider") or {}).items()):
            a = sum(c for vv, c in vc.items() if str(vv).startswith("ALIVE"))
            d = vc.get("DEAD", 0)
            if a + d:
                w.writerow([p, a, d, round(100.0 * a / (a + d), 2)])
    with open(tdir / "table4_leak_decay.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["year_introduced", "dead", "alive", "dead_rate_pct"])
        for yr, d0 in sorted(decay.items()):
            w.writerow([yr, d0["dead"], d0["alive"], d0["dead_rate_pct"]])
    with open(tdir / "table5_alive_masked.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["provider", "key_masked", "verdict", "days_public", "first_repo", "first_file", "first_line", "first_commit", "first_date"])
        for e in alive:
            l0 = e["locations"][0] if e["locations"] else {}
            w.writerow([e["provider"], e["mask"], e["verdict"], e.get("days_public", "?"),
                        l0.get("repo", ""), l0.get("file", ""), l0.get("line", ""),
                        l0.get("commit", ""), l0.get("date", "")])
    with open(tdir / "table6_baseline.csv", "w", newline="") as fh:
        w = csv.writer(fh)
        for k, v in bl.items():
            w.writerow([k, v])
    return tdir

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="leakhound-out")
    args = ap.parse_args()
    base = Path(args.base).resolve()

    keys = {}          # (provider, value) -> merged entry
    lane_stats = defaultdict(lambda: {"files": 0, "repos": set(), "candidates": 0,
                                      "verdicts": Counter()})
    baseline = {"repos": set(), "repos_with_llm": set(), "candidates": 0,
                "repos_with_format": set(), "format_candidates": 0}

    for lane, repo, data in load_all(base):
        st = lane_stats[lane]
        findings = data.get("findings", [])
        if findings:
            st["files"] += 1
            st["repos"].add(repo)
        if lane == "baseline-random":
            baseline["repos"].add(repo)
        for f in findings:
            verdict = ((f.get("verified") or {}).get("verdict")) or "NOT_CHECKED"
            is_llm = f.get("tier") == "llm"
            is_live = str(verdict).startswith("ALIVE")
            if is_llm:
                st["candidates"] += 1
                is_format = f.get("confidence") == "FORMAT" and not f.get("allowlisted")
                if lane == "baseline-random":
                    baseline["candidates"] += 1
                    baseline["repos_with_llm"].add(repo)
                    if is_format:
                        baseline["format_candidates"] += 1
                        baseline["repos_with_format"].add(repo)
            if not (is_llm or is_live):
                continue  # classic-tier noise without verified liveness stays out of key-level stats
            st["verdicts"][verdict] += 1
            k = (f["provider"], f["value"], f.get("tier", "classic"))
            e = keys.get(k)
            if e is None:
                e = keys[k] = {"provider": f["provider"], "rule": f["rule"], "tier": f.get("tier", "classic"),
                               "value": f["value"],
                               "mask": f.get("value_masked") or mask(f["value"]),
                               "verdict": verdict, "detail": (f.get("verified") or {}).get("detail", ""),
                               "locations": []}
            else:
                if VERDICT_RANK.get(verdict, 0) > VERDICT_RANK.get(e["verdict"], 0):
                    e["verdict"], e["detail"] = verdict, (f.get("verified") or {}).get("detail", e["detail"])
            e["locations"].append({"lane": lane, "repo": repo, "file": f["file"],
                                   "line": f["line"], "commit": (f.get("first_seen") or {}).get("sha", "?"),
                                   "date": (f.get("first_seen") or {}).get("date", "?")})

    alive = [e for e in keys.values() if str(e["verdict"]).startswith("ALIVE")]
    vrank = Counter()
    for e in keys.values():
        vrank[e["verdict"]] += 1

    # exposure duration (days since first public commit containing the key)
    now = datetime.now(timezone.utc)
    for e in alive:
        try:
            d0 = datetime.fromisoformat(e["locations"][0]["date"])
            e["days_public"] = (now - d0).days
        except Exception:
            e["days_public"] = None

    # auto-revocation gap: GitHub secret-scanning partner providers vs the rest
    PARTNER_PROVIDERS = {"OpenAI", "Anthropic", "Google (Gemini)"}
    pv = defaultdict(Counter)
    for e in keys.values():
        pv[e["provider"]][e["verdict"]] += 1

    def _group(group):
        a = sum(c for p in group for v, c in pv.get(p, {}).items() if str(v).startswith("ALIVE"))
        d = sum(c for p in group for v, c in pv.get(p, {}).items() if v == "DEAD")
        return a, d, (round(100.0 * a / (a + d), 2) if a + d else None)

    ga, gd, gr = _group(PARTNER_PROVIDERS)
    na = sum(c for p, vc in pv.items() if p not in PARTNER_PROVIDERS for v, c in vc.items() if str(v).startswith("ALIVE"))
    nd = sum(c for p, vc in pv.items() if p not in PARTNER_PROVIDERS for v, c in vc.items() if v == "DEAD")
    nr = (round(100.0 * na / (na + nd), 2) if na + nd else None)
    partner_analysis = {
        "partner_providers": {"alive": ga, "dead": gd, "live_rate_pct": gr},
        "non_partner_providers": {"alive": na, "dead": nd, "live_rate_pct": nr},
        "assumption": "partner = GitHub secret-scanning partner program (OpenAI / Anthropic / Google)",
        "per_provider": {p: dict(vc) for p, vc in sorted(pv.items())},
    }

    # leak decay — verdict rate by year the key first appeared publicly
    decay = defaultdict(lambda: {"dead": 0, "alive": 0})
    for e in keys.values():
        try:
            yr = str(e["locations"][0]["date"])[:4]
        except Exception:
            continue
        if str(e["verdict"]).startswith("ALIVE"):
            decay[yr]["alive"] += 1
        elif e["verdict"] == "DEAD":
            decay[yr]["dead"] += 1
    decay_analysis = {("unknown-date" if yr == "?" else yr): {"dead": v["dead"], "alive": v["alive"],
                           "dead_rate_pct": round(100.0 * v["dead"] / (v["dead"] + v["alive"]), 1)}
                      for yr, v in sorted(decay.items()) if v["dead"] + v["alive"] > 0}

    out_json = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "lanes": {l: {"candidate_findings": s["candidates"], "files_with_findings": s["files"],
                      "repos": sorted(s["repos"]), "verdicts": dict(s["verdicts"])}
                  for l, s in sorted(lane_stats.items())},
        "distinct_keys": len(keys),
        "verdicts": dict(vrank),
        "alive": alive,
        "partner_analysis": partner_analysis,
        "leak_decay_by_year": decay_analysis,
        "baseline": {"repos_scanned": len(baseline["repos"]),
                     "repos_with_llm_candidate": len(baseline["repos_with_llm"]),
                     "candidates": baseline["candidates"],
                     "repos_with_format_valid_candidate": len(baseline["repos_with_format"]),
                     "format_valid_candidates": baseline["format_candidates"]},
    }
    (base / "combined.json").write_text(json.dumps(out_json, indent=2, ensure_ascii=False))

    L = ["# COMBINED leakhound study — all lanes (MASKED)", "",
         f"generated: {out_json['generated_at']}", "",
         f"- Distinct LLM keys: **{len(keys)}** | verdicts: {dict(vrank)}",
         f"- ALIVE*: **{len(alive)}** (WITH_BALANCE / ZERO_BALANCE / unknown-balance)",
         "", "## Surface × verdict matrix", "",
         "| lane | candidates | files | repos | " + " | ".join(name for name, _ in sorted(VERDICT_RANK.items(), key=lambda x: -x[1])) + " |",
         "|---|---|---|---|" + "---|" * len(VERDICT_RANK)]
    order = [" | ".join([l, str(s["candidates"]), str(s["files"]), str(len(s["repos"]))] +
                        [str(s["verdicts"].get(v, 0)) for v, _ in sorted(VERDICT_RANK.items(), key=lambda x: -x[1])])
             for l, s in sorted(lane_stats.items())]
    for row in order:
        L.append("| " + row + " |")
    L += ["", "## Auto-revocation gap — partner vs non-partner providers", "",
          f"Assumption: {partner_analysis['assumption']}", "",
          "| group | ALIVE* | DEAD | live rate |", "|---|---|---|---|",
          f"| partner-program providers | {ga} | {gd} | {gr}% |",
          f"| non-partner providers | {na} | {nd} | {nr}% |", "",
          "Per-provider breakdown (ALIVE* / DEAD / rate, only verified counts):", "",
          "| provider | ALIVE* | DEAD | live rate |", "|---|---|---|---|"]
    for p, vc in sorted(pv.items()):
        a = sum(c for v, c in vc.items() if str(v).startswith("ALIVE"))
        d = vc.get("DEAD", 0)
        if a + d == 0:
            continue
        L.append(f"| {p} | {a} | {d} | {round(100.0 * a / (a + d), 2)}% |")
    if decay_analysis:
        L += ["", "## Leak decay — dead-rate by year of first public introduction", "",
              "| year introduced | DEAD | ALIVE* | dead rate |", "|---|---|---|---|"]
        for yr, d0 in decay_analysis.items():
            L.append(f"| {yr} | {d0['dead']} | {d0['alive']} | {d0['dead_rate_pct']}% |")
        L += ["", "(older introductions had more time to be discovered and revoked; "
              "the curve approximates the discovery/revocation decay of leaked LLM keys.)"]
    if alive:
        L += ["", "## ALIVE keys (masked — full values in restricted findings.json only)", "",
              "| provider | key (masked) | verdict | days public | locations |", "|---|---|---|---|---|"]
        for e in sorted(alive, key=lambda x: VERDICT_RANK.get(x["verdict"], 0), reverse=True):
            locs = "; ".join(f"{l['repo']} `{l['file']}:{l['line']}` ({l['lane']}, {l['date'][:10]})"
                             for l in e["locations"][:4])
            L.append(f"| {e['provider']} | `{e['mask']}` | {e['verdict']} | {e.get('days_public', '?')} | {locs} |")
    if baseline["repos"]:
        rate = 100.0 * len(baseline["repos_with_llm"]) / max(1, len(baseline["repos"]))
        frate = 100.0 * len(baseline["repos_with_format"]) / max(1, len(baseline["repos"]))
        L += ["", "## Directed vs baseline (methodology)", "",
              f"- baseline-random (unbiased recently-created repos): "
              f"{len(baseline['repos_with_llm'])}/{len(baseline['repos'])} repos had ≥1 LLM candidate ({rate:.1f}%) "
              f"— candidates: {baseline['candidates']}",
              f"- format-valid candidates only (allowlist-excluded): "
              f"{len(baseline['repos_with_format'])}/{len(baseline['repos'])} repos ({frate:.1f}%), "
              f"{baseline['format_candidates']} candidates",
              "- directed lanes (code-search-derived) are intentionally candidate-enriched; "
              "prevalence claims must use the baseline number, discovery yield uses directed lanes."]
    L += ["", "## Notes", "",
          "- Verification read-only + mutated bogus-value control; ALIVE requires contrast.",
          "- Full key values live ONLY in per-lane findings.json (restricted dataset).",
          "- Regenerate after each wave: `python3 -I combine.py`."]
    (base / "COMBINED-SUMMARY.md").write_text("\n".join(L))
    try:
        tdir = export_csv(base, lane_stats, list(keys.values()), alive, partner_analysis, decay_analysis, baseline)
        print(f"[combine] csv tables: {tdir}")
    except Exception as e:
        print(f"[combine][warn] csv export failed: {e}", file=sys.stderr)
    print(f"[combine] lanes={len(lane_stats)} distinct_keys={len(keys)} alive={len(alive)}")
    print(f"[combine] wrote {base/'COMBINED-SUMMARY.md'} + {base/'combined.json'}")

if __name__ == "__main__":
    main()
