#!/usr/bin/env python3
"""
combine.py — aggregate ALL leakhound lanes into the final research report.

Merges every findings.json under leakhound-out/ (all waves, gists, wikis,
artifacts, issues, npm, baseline, dork batches), deduplicates identical
(provider, value) pairs across lanes, resolves verdicts by strictness, and
emits the masked COMBINED-SUMMARY.md + combined.json + CSV tables for the
study report.

Run anytime:  python3 -I combine.py [--base /path/to/leakhound-out]
"""

from __future__ import annotations

import argparse
import csv
import glob
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from fractions import Fraction
from math import comb
from pathlib import Path
from statistics import median

TOOL = Path(__file__).resolve().parent / "leakhound.py"
CONF_RANK = {"FORMAT": 3, "CONTEXT": 2, "LOW": 1}

LANE_OF = {
    "wave1": "history-directed", "wave2": "history-directed",
    "wave3": "history+prs-directed", "wave5-wiki": "wiki",
    "wave6-artifacts": "artifacts+logs", "wave7-issues": "issues",
    "wave8-baseline": "baseline-random", "wave9-npm": "npm",
    "wave10-hf": "hf-datasets", "wave4-gists": "gists", "wave4b-gists": "gists",
    "wave4b-gists-deep": "gists", "wave8b-baseline": "baseline-random",
    "wave8b-baseline-deep": "baseline-random",
    "wave11-baseline": "baseline-random", "wave11b-baseline": "baseline-random",
}

LANE_DESCRIPTIONS = {
    "history-directed": "code-search-directed repositories, full git history",
    "history+prs-directed": "directed repositories, full history + PR head refs",
    "wiki": "<repo>.wiki.git companion repositories of candidate repositories",
    "artifacts+logs": "release assets, Actions artifacts and run logs of candidate repositories",
    "issues": "issue and pull-request bodies matching key literals",
    "baseline-random": "unbiased frame: most recently created non-fork repositories (<50 MB), newest first",
    "gists": "public gists scanned as standalone git repositories",
    "npm": "npm package tarballs, keyword-matched",
    "hf-datasets": "HuggingFace public dataset files",
    "dork-repos": "web-search (dork) discovered repositories, full history",
}

# Tool-validation scans (planted-key test repositories, pilot sweeps) are not
# measurements: reported separately, never part of study totals.
NON_STUDY_LANES = {"demo-repos", "demo-sweep"}

VERDICT_RANK = {
    "ALIVE_WITH_BALANCE": 6, "ALIVE_ZERO_BALANCE": 5, "ALIVE": 4,
    "DEAD": 3, "UNVERIFIED": 2, "NOT_CHECKED": 1,
}

# GitHub secret-scanning partner status per the official pattern list —
# docs.github.com/code-security/secret-scanning/introduction/
# supported-secret-scanning-patterns, "Partner" column, checked 2026-12-09.
# True = the provider is notified of public leaks and revokes them itself.
# leakhound's google_gemini rule matches the AIza… "Google API Key" pattern
# (partner), not the separate "Google Gemini API Key" pattern (not a partner).
# Labels absent here (None) stay out of the partner comparison.
PARTNER_STATUS = {
    "OpenAI": True, "Anthropic": True, "Google (Gemini)": True, "Groq": True,
    "xAI (Grok)": True, "OpenRouter": True, "Hugging Face": True, "Replicate": True,
    "Azure OpenAI": True,
    "Alibaba DashScope/Qwen": False, "Zhipu (GLM)": False, "Moonshot (Kimi)": False,
    "DeepSeek": False, "Mistral AI": False, "Cohere": False, "Together AI": False,
    "Fireworks AI": False, "Perplexity": False, "Weights & Biases": False,
    "AI21 Labs": False, "SiliconFlow": False,
    "GitHub": True, "Slack": True, "Stripe": True, "SendGrid": True, "npm": True,
    "Discord": True, "AWS": True,
    "GitLab": False, "Telegram": False,
}
PARTNER_SOURCE = ("GitHub docs, 'Supported secret scanning patterns' "
                  "(Partner column), checked 2026-12-09")
PARTNER_LABEL = {True: "yes", False: "no", None: "not listed"}

# Paths whose only copies of a key make it more likely a placeholder than a
# credential: test/fixture/example directories, test files, README/CHANGELOG.
TEST_DOC_RX = re.compile(
    r"(^|/)(tests?|specs?|__tests__|__snapshots__|fixtures?|examples?|samples?|demos?|docs?|benchmarks?|mocks?)(/|$)"
    r"|(^|/)(test_[^/]*|[^/]*_test\.[a-z0-9]+|[^/]*\.(test|spec)\.[a-z0-9]+|conftest\.py"
    r"|README[^/]*|CHANGELOG[^/]*)$", re.IGNORECASE)

REPO_LABEL_RX = re.compile(r"^[\w.-]+/[\w.-]+$")


def mask(v: str) -> str:
    return (v[:6] + "…" + v[-4:]) if len(v) > 12 else v[:2] + "…"


def is_alive(e) -> bool:
    return str(e["verdict"]).startswith("ALIVE")


def is_verified(e) -> bool:
    return e["verdict"] == "DEAD" or is_alive(e)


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
    """Yield (lane, repo_label, dataset_dir, data) for every findings.json under base."""
    patterns = [str(base / "*" / "findings.json"), str(base / "*" / "*" / "findings.json")]
    for fj in sorted({f for pat in patterns for f in glob.glob(pat)}):
        try:
            data = json.loads(Path(fj).read_text(encoding="utf-8"))
        except Exception:
            continue
        parts = fj.replace("\\", "/").split("/")
        src = parts[parts.index("leakhound-out") + 1] if "leakhound-out" in parts else fj
        lane = lane_of(fj)
        repo = data.get("target", {}).get("url", fj)
        if "github.com/" in repo and "gist" not in repo:
            repo = repo.split("github.com/")[1].replace(".git", "")
        yield lane, repo, src, data


def wilson_ci(k: int, n: int, z: float = 1.959963984540054):
    """95% Wilson score interval for k/n, in percent."""
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * (p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5 / d
    return [round(100 * max(0.0, c - h), 2), round(100 * min(1.0, c + h), 2)]


def fisher_p(a: int, b: int, c: int, d: int) -> float:
    """Two-sided Fisher exact p for [[a, b], [c, d]] — the sum of the table
    probabilities no greater than the observed one, in exact integer arithmetic."""
    r1, r2, c1 = a + b, c + d, a + c

    def ways(x):
        return comb(r1, x) * comb(r2, c1 - x)

    lo, hi = max(0, c1 - r2), min(r1, c1)
    obs = ways(a)
    num = sum(w for x in range(lo, hi + 1) if (w := ways(x)) <= obs)
    den = sum(ways(x) for x in range(lo, hi + 1))
    return float(Fraction(num, den)) if den else 1.0


def fmt_p(p) -> str:
    if p is None:
        return "n/a"
    return f"{p:.1e}" if p < 1e-4 else f"{p:.4f}"


def rate_block(alive: int, dead: int) -> dict:
    n = alive + dead
    out = {"alive": alive, "dead": dead,
           "live_rate_pct": round(100.0 * alive / n, 2) if n else None,
           "ci95_pct": wilson_ci(alive, n)}
    if n and alive == 0:  # one-sided exact (Clopper–Pearson) bound for a zero count
        out["exact_95_upper_pct"] = round(100 * (1 - 0.05 ** (1.0 / n)), 2)
    return out


def two_by_two(entries, pred) -> dict:
    """pred(e) -> True (partner) / False (non-partner) / None (out of scope).

    Key level is the primary unit. Because keys cluster inside repositories,
    the same table is repeated with the repository–group pair as the unit
    (alive = that repository has at least one live key in that group).
    """
    cnt = {"partner": [0, 0], "non_partner": [0, 0]}
    units = {"partner": set(), "non_partner": set()}
    live_units = {"partner": set(), "non_partner": set()}
    for e in entries:
        g = pred(e)
        if g is None:
            continue
        name = "partner" if g else "non_partner"
        live = is_alive(e)
        cnt[name][0 if live else 1] += 1
        for r in e["repos"]:
            units[name].add(r)
            if live:
                live_units[name].add(r)
    lu = {g: len(live_units[g]) for g in units}
    un = {g: len(units[g]) for g in units}
    return {
        "partner": rate_block(*cnt["partner"]),
        "non_partner": rate_block(*cnt["non_partner"]),
        "fisher_two_sided_p": fisher_p(cnt["partner"][0], cnt["partner"][1],
                                       cnt["non_partner"][0], cnt["non_partner"][1]),
        "repositories": un,
        "repositories_with_live_key": lu,
        "repository_level": {
            "partner": rate_block(lu["partner"], un["partner"] - lu["partner"]),
            "non_partner": rate_block(lu["non_partner"], un["non_partner"] - lu["non_partner"]),
            "fisher_two_sided_p": fisher_p(lu["partner"], un["partner"] - lu["partner"],
                                           lu["non_partner"], un["non_partner"] - lu["non_partner"]),
        },
    }


def _dt(s):
    try:
        d = datetime.fromisoformat(s)
    except Exception:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


class Revalidator:
    """The released rule set, used to re-test stored candidates.

    Candidates were collected under successive rule revisions. Where the stored
    line still holds the value it can be tested directly: a line that carries
    the rule's keyword but no longer matches the rule's regex proves the
    candidate stale. Stored snippets are truncated, so most lines cannot be
    re-tested — those are inconclusive, never stale.
    """

    def __init__(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("lh", str(TOOL))
        lh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lh)
        self.rules = {r["id"]: r for r in lh.compile_rules(None)}
        self.version = lh.TOOL_VERSION

    def proof(self, f) -> str:
        """'valid', 'stale' or 'inconclusive' for one stored finding."""
        r = self.rules.get(f.get("rule"))
        line = f.get("snippet") or ""
        if r is None or f["value"] not in line:
            return "stale" if r is None else "inconclusive"
        low = line.lower()
        if (r["kw"] and not all(k in low for k in r["kw"])) or \
           (r["kw_any"] and not any(k in low for k in r["kw_any"])):
            return "inconclusive"  # the keyword may sit outside the stored window
        rx = re.compile(r["rx"])
        for m in rx.finditer(line):
            if any(x.strip().strip("\"'") == f["value"]
                   for x in [m.group(0)] + [g for g in m.groups() if g]):
                return "valid"
        return "stale"


def provably_stale_keys(base: Path, rv: Revalidator) -> set:
    """Keys whose every stored occurrence the released rules would no longer match."""
    proofs = defaultdict(set)
    for _lane, _repo, _src, data in load_all(base):
        if _lane in NON_STUDY_LANES:
            continue
        for f in data.get("findings", []):
            verdict = (f.get("verified") or {}).get("verdict") or "NOT_CHECKED"
            if f.get("tier") == "llm" or verdict == "DEAD" or verdict.startswith("ALIVE"):
                proofs[(f["provider"], f["value"], f.get("tier", "classic"))].add(rv.proof(f))
    return {k for k, p in proofs.items() if "valid" not in p and "stale" in p}


def export_csv(base: Path, lanes, totals, keys_list, alive, pa, decay, bl):
    """Paper-ready tables as CSVs (import directly into LaTeX/Excel)."""
    tdir = base / "tables"
    tdir.mkdir(exist_ok=True)
    vcols = [v for v, _ in sorted(VERDICT_RANK.items(), key=lambda x: -x[1])]

    def table(name, header, rows):
        with open(tdir / name, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(header)
            w.writerows(rows)

    table("table1_surface_matrix.csv", ["lane", "description", "targets_scanned", "candidates",
                                        "repos_with_candidates", "files_with_findings"],
          [[l, s["description"], s["targets_scanned"], s["candidate_findings"],
            len(s["repos"]), s["files_with_findings"]] for l, s in sorted(lanes.items())])
    table("table2_verdicts.csv", ["lane"] + vcols,
          [[l] + [s["verdicts"].get(v, 0) for v in vcols] for l, s in sorted(lanes.items())])
    table("table3_provider_liverate.csv",
          ["provider", "tier", "partner", "alive", "dead", "live_rate_pct", "ci95_low", "ci95_high"],
          [[p, d["tier"], PARTNER_LABEL[d["partner"]], b["alive"], b["dead"], b["live_rate_pct"], *b["ci95_pct"]]
           for p, d in sorted(pa["per_provider"].items()) for b in [rate_block(d["alive"], d["verdicts"].get("DEAD", 0))]])
    table("table4_leak_decay.csv", ["year_introduced", "dead", "alive", "dead_rate_pct", "ci95_low", "ci95_high"],
          [[yr, d0["dead"], d0["alive"], d0["dead_rate_pct"], *d0["ci95_pct"]] for yr, d0 in sorted(decay.items())])
    table("table5_alive_masked.csv",
          ["provider", "key_masked", "verdict", "days_since_first_commit", "first_repo", "first_file",
           "first_line", "first_commit", "first_date"],
          [[e["provider"], e["mask"], e["verdict"], e["days_since_first_commit"], l["repo"], l["file"],
            l["line"], l["commit"], l["date"][:10]] for e in alive for l in [e["first_location"]]])
    table("table6_baseline.csv", ["metric", "value", "ci95_low", "ci95_high"],
          [["repos_scanned", bl["repos_scanned"], "", ""],
           ["repos_with_llm_candidate", bl["repos_with_llm_candidate"], *bl["ci95_pct"]["with_llm_candidate"]],
           ["repos_with_format_valid_candidate", bl["repos_with_format_valid_candidate"],
            *bl["ci95_pct"]["with_format_valid_candidate"]],
           ["verified_candidates_dead", bl["verdicts"].get("DEAD", 0), "", ""],
           ["verified_candidates_alive", bl["alive_keys"], *bl["ci95_pct"]["alive_keys"]]])
    rows = []
    for scope, t in pa["scopes"].items():
        for g in ("partner", "non_partner"):
            b = t[g]
            rows.append([scope, g, b["alive"], b["dead"], b["live_rate_pct"], *b["ci95_pct"], t["fisher_two_sided_p"]])
    table("table7_inference.csv", ["scope", "group", "alive", "dead", "live_rate_pct",
                                   "ci95_low", "ci95_high", "fisher_two_sided_p"], rows)
    return tdir


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="leakhound-out")
    args = ap.parse_args()
    base = Path(args.base).resolve()

    # first-seen sidecar from attribute_backfill.py (sha + date per blob)
    backfill, backfill_blobs = {}, 0
    bf_path = base / "attribution-backfill.json"
    if bf_path.exists():
        try:
            backfill = json.loads(bf_path.read_text(encoding="utf-8")).get("repos", {})
            backfill_blobs = sum(len(v) for v in backfill.values())
        except Exception:
            backfill = {}

    rv = Revalidator()
    stale_keys = provably_stale_keys(base, rv)

    keys = {}          # (provider, value, tier) -> merged entry
    lane_stats = defaultdict(lambda: {"files": 0, "targets": 0, "sources": set(), "repos": set(),
                                      "candidates": 0, "verdicts": Counter()})
    excluded = defaultdict(lambda: {"targets": 0, "llm_keys": set()})
    all_repos = set()
    baseline = {"repos": set(), "repos_with_llm": set(), "candidates": 0,
                "repos_with_format": set(), "format_candidates": 0, "keys": {}}
    stale_findings = 0

    for lane, repo, src, data in load_all(base):
        findings = data.get("findings", [])
        if lane in NON_STUDY_LANES:
            ex = excluded[lane]
            ex["targets"] += 1
            ex["llm_keys"].update((f["provider"], f["value"]) for f in findings if f.get("tier") == "llm")
            continue
        st = lane_stats[lane]
        st["targets"] += 1
        st["sources"].add(src)
        if REPO_LABEL_RX.match(repo):
            all_repos.add(repo)
        is_baseline = lane == "baseline-random"
        if is_baseline:
            baseline["repos"].add(repo)
        if findings:
            st["files"] += 1
            st["repos"].add(repo)
        for f in findings:
            verdict = ((f.get("verified") or {}).get("verdict")) or "NOT_CHECKED"
            llm = f.get("tier") == "llm"
            live = verdict.startswith("ALIVE")
            k = (f["provider"], f["value"], f.get("tier", "classic"))
            if k in stale_keys:  # released rules no longer produce this candidate
                stale_findings += 1
                continue
            if llm:
                st["candidates"] += 1
                if is_baseline:
                    baseline["candidates"] += 1
                    baseline["repos_with_llm"].add(repo)
                    if f.get("confidence") == "FORMAT" and not f.get("allowlisted"):
                        baseline["format_candidates"] += 1
                        baseline["repos_with_format"].add(repo)
            # the surface matrix stays LLM-focused; classic-tier credentials
            # enter only the key-level table below, DEAD and ALIVE alike
            if llm or live:
                st["verdicts"][verdict] += 1
            if not (llm or live or verdict == "DEAD"):
                continue
            if is_baseline:
                bk = baseline["keys"].setdefault(k, verdict)
                if VERDICT_RANK[verdict] > VERDICT_RANK.get(bk, 0):
                    baseline["keys"][k] = verdict
            e = keys.get(k)
            if e is None:
                e = keys[k] = {"provider": f["provider"], "rule": f["rule"], "tier": f.get("tier", "classic"),
                               "value": f["value"], "mask": f.get("value_masked") or mask(f["value"]),
                               "verdict": verdict, "detail": (f.get("verified") or {}).get("detail", ""),
                               "locations": [], "confidence": f.get("confidence"),
                               "allowlisted": bool(f.get("allowlisted"))}
            elif VERDICT_RANK.get(verdict, 0) > VERDICT_RANK.get(e["verdict"], 0):
                e["verdict"], e["detail"] = verdict, (f.get("verified") or {}).get("detail", e["detail"])
            e["allowlisted"] = e.get("allowlisted") or bool(f.get("allowlisted"))
            if CONF_RANK.get(f.get("confidence"), 0) > CONF_RANK.get(e.get("confidence"), 0):
                e["confidence"] = f.get("confidence")
            fs = f.get("first_seen") or {}
            date, sha, blob = fs.get("date", "?"), fs.get("sha", "?"), f.get("blob_sha")
            if (not date or date == "?") and blob and (backfill.get(repo) or {}).get(blob):
                date, sha = backfill[repo][blob]["date"], backfill[repo][blob]["sha"]
            e["locations"].append({"lane": lane, "repo": repo, "file": f["file"], "line": f["line"],
                                   "commit": sha, "date": date or "?", "blob": blob})

    # earliest dated location = first public introduction of the key
    now = datetime.now(timezone.utc)
    dated = undated = 0
    for e in keys.values():
        for loc in e["locations"]:
            loc["_dt"] = _dt(loc["date"])
        ds = [loc for loc in e["locations"] if loc["_dt"]]
        first = min(ds, key=lambda loc: loc["_dt"]) if ds else None
        e["first_location"] = first
        e["repos"] = sorted({loc["repo"] for loc in e["locations"]})
        e["test_doc_only"] = bool(e["locations"]) and all(
            TEST_DOC_RX.search(loc["file"] or "") for loc in e["locations"])
        if is_verified(e):
            dated += first is not None
            undated += first is None
        e["days_since_first_commit"] = (now - first["_dt"]).days if (first and is_alive(e)) else None

    llm_keys = [e for e in keys.values() if e["tier"] == "llm"]
    classic_keys = [e for e in keys.values() if e["tier"] != "llm"]
    verified_llm = [e for e in llm_keys if is_verified(e)]
    alive = sorted((e for e in keys.values() if is_alive(e)),
                   key=lambda x: (-VERDICT_RANK.get(x["verdict"], 0), -(x["days_since_first_commit"] or -1)))
    vrank = Counter(e["verdict"] for e in llm_keys)
    classic_rank = Counter(e["verdict"] for e in classic_keys)

    # confidence classes: FORMAT/CONTEXT candidates are the reportable set;
    # LOW matches (hash digests, base64 windows) are never submitted for verification
    classes = Counter(e.get("confidence") for e in llm_keys)
    nc_reasons = Counter()
    for e in llm_keys:
        if e["verdict"] != "NOT_CHECKED":
            continue
        if not (rv.rules.get(e["rule"]) or {}).get("verify"):
            nc_reasons["no safe read-only endpoint"] += 1
        elif e.get("allowlisted"):
            nc_reasons["matched the placeholder denylist"] += 1
        elif e.get("confidence") not in ("FORMAT", "CONTEXT"):
            nc_reasons["low-confidence match, not submitted"] += 1
        elif "cap" in (e.get("detail") or ""):
            nc_reasons["per-repository verification cap"] += 1
        else:
            nc_reasons["not submitted when scanned"] += 1
    candidate_classes = {
        "format": classes.get("FORMAT", 0), "context": classes.get("CONTEXT", 0),
        "low": classes.get("LOW", 0),
        "verified_by_class": {c: sum(1 for e in verified_llm if e.get("confidence") == c)
                              for c in ("FORMAT", "CONTEXT", "LOW")},
        "not_checked_reasons": dict(nc_reasons),
        "rule_revalidation": {"tool_version": rv.version, "stale_keys_removed": len(stale_keys),
                              "stale_findings_removed": stale_findings,
                              "note": "removed only where every stored occurrence is provably stale; "
                                      "truncated snippets are inconclusive and kept"},
    }

    # auto-revocation gap: GitHub secret-scanning partner providers vs the rest
    def pred_llm(e):
        return PARTNER_STATUS.get(e["provider"]) if (e["tier"] == "llm" and is_verified(e)) else None

    def pred_all(e):
        return PARTNER_STATUS.get(e["provider"]) if is_verified(e) else None

    def pred_llm_strict(e):
        return None if e["test_doc_only"] else pred_llm(e)

    scopes = {
        "llm_tier": two_by_two(verified_llm, pred_llm),
        "all_tiers": two_by_two([e for e in keys.values() if is_verified(e)], pred_all),
        "llm_tier_excl_test_doc_only": two_by_two(verified_llm, pred_llm_strict),
    }
    per_provider = {}
    for e in keys.values():
        d = per_provider.setdefault(e["provider"], {"tier": e["tier"], "partner": PARTNER_STATUS.get(e["provider"]),
                                                    "distinct_keys": 0, "verdicts": Counter()})
        d["distinct_keys"] += 1
        if is_verified(e):
            d["verdicts"][e["verdict"]] += 1
    for d in per_provider.values():
        d["alive"] = sum(c for v, c in d["verdicts"].items() if str(v).startswith("ALIVE"))
        b = rate_block(d["alive"], d["verdicts"].get("DEAD", 0))
        d["live_rate_pct"], d["ci95_pct"] = b["live_rate_pct"], b["ci95_pct"]
    partner_analysis = {
        "source": PARTNER_SOURCE,
        "scopes": scopes,
        "unclassified_verified_llm_keys": sum(
            1 for e in verified_llm if e["provider"] not in PARTNER_STATUS),
        "test_doc_only_keys": {"partner": sum(1 for e in verified_llm if pred_llm(e) and e["test_doc_only"]),
                               "non_partner": sum(1 for e in verified_llm if pred_llm(e) is False and e["test_doc_only"])},
        "per_provider": {p: {**d, "verdicts": dict(d["verdicts"])} for p, d in sorted(per_provider.items())},
    }

    # leak decay — verdict by year the key first appeared in a public commit
    decay = defaultdict(lambda: {"dead": 0, "alive": 0})
    for e in verified_llm:
        yr = str(e["first_location"]["_dt"].year) if e["first_location"] else "unknown-date"
        decay[yr]["alive" if is_alive(e) else "dead"] += 1
    decay_analysis = {yr: {"dead": v["dead"], "alive": v["alive"],
                           "dead_rate_pct": round(100.0 * v["dead"] / (v["dead"] + v["alive"]), 1),
                           "ci95_pct": wilson_ci(v["dead"], v["dead"] + v["alive"])}
                      for yr, v in sorted(decay.items()) if v["dead"] + v["alive"] > 0}

    days = sorted(e["days_since_first_commit"] for e in alive if e["days_since_first_commit"] is not None)
    exposure = {"n_keys": len(alive), "n_dated": len(days),
                "min": days[0] if days else None, "median": median(days) if days else None,
                "max": days[-1] if days else None, "all_dated": len(days) == len(alive)}

    def public_entry(e):  # combined.json carries masks only — never the value
        out = {k: v for k, v in e.items() if k not in ("value", "locations", "first_location")}
        out["locations"] = [{k: v for k, v in loc.items() if k != "_dt"} for loc in e["locations"]]
        out["first_location"] = ({k: v for k, v in e["first_location"].items() if k != "_dt"}
                                 if e["first_location"] else None)
        return out

    bl_n = len(baseline["repos"])
    bl_alive = sum(1 for v in baseline["keys"].values() if str(v).startswith("ALIVE"))
    baseline_out = {
        "repos_scanned": bl_n,
        "repos_with_llm_candidate": len(baseline["repos_with_llm"]),
        "candidates": baseline["candidates"],
        "repos_with_format_valid_candidate": len(baseline["repos_with_format"]),
        "format_valid_candidates": baseline["format_candidates"],
        "distinct_keys": len(baseline["keys"]), "alive_keys": bl_alive,
        "verdicts": dict(Counter(baseline["keys"].values())),
        "ci95_pct": {"with_llm_candidate": wilson_ci(len(baseline["repos_with_llm"]), bl_n),
                     "with_format_valid_candidate": wilson_ci(len(baseline["repos_with_format"]), bl_n),
                     "alive_keys": wilson_ci(bl_alive, bl_n)},
    }
    if bl_alive == 0 and bl_n:
        baseline_out["alive_keys_exact_95_upper_pct"] = round(100 * (1 - 0.05 ** (1.0 / bl_n)), 2)

    lanes_out = {l: {"description": LANE_DESCRIPTIONS.get(l, ""), "sources": sorted(s["sources"]),
                     "targets_scanned": s["targets"], "candidate_findings": s["candidates"],
                     "files_with_findings": s["files"], "repos": sorted(s["repos"]),
                     "verdicts": dict(s["verdicts"])}
                 for l, s in sorted(lane_stats.items())}
    totals = {
        "targets_scanned": sum(s["targets_scanned"] for s in lanes_out.values()),
        "distinct_repositories": len(all_repos),
        "llm_candidates": sum(s["candidate_findings"] for s in lanes_out.values()),
        "distinct_llm_keys": len(llm_keys),
        "reportable_keys": classes.get("FORMAT", 0) + classes.get("CONTEXT", 0),
        "verified_llm_keys": len(verified_llm),
        "classic_verified": {"alive": sum(1 for e in classic_keys if is_alive(e)),
                             "dead": sum(1 for e in classic_keys if e["verdict"] == "DEAD")},
        "distinct_keys": len(keys),
    }
    out_json = {
        "generated_at": now.isoformat(),
        "totals": totals,
        "candidate_classes": candidate_classes,
        "lanes": lanes_out,
        "distinct_keys": len(llm_keys),
        "verdicts": dict(vrank),
        "classic_verdicts": dict(classic_rank),
        "alive": [public_entry(e) for e in alive],
        "partner_analysis": partner_analysis,
        "leak_decay_by_year": decay_analysis,
        "exposure": exposure,
        "baseline": baseline_out,
        "attribution": {"dated_verified_keys": dated, "undated_verified_keys": undated,
                        "sidecar": "attribution-backfill.json", "sidecar_blobs": backfill_blobs},
        "excluded_lanes": {l: {"targets": x["targets"], "distinct_llm_keys": len(x["llm_keys"])}
                           for l, x in sorted(excluded.items())},
    }
    (base / "combined.json").write_text(json.dumps(out_json, indent=2, ensure_ascii=False))

    s_llm = scopes["llm_tier"]
    L = ["# COMBINED leakhound study — all lanes (MASKED)", "",
         f"generated: {out_json['generated_at']}", "",
         f"- Targets scanned: **{totals['targets_scanned']}** lane-targets "
         f"({totals['distinct_repositories']} distinct repositories) across {len(lanes_out)} study lanes",
         f"- Distinct LLM-provider keys: **{len(llm_keys)}** | verdicts: {dict(vrank)}",
         f"- Verified LLM keys (DEAD or ALIVE*): **{len(verified_llm)}** of "
         f"{totals['reportable_keys']} reportable candidates "
         f"({100.0 * len(verified_llm) / max(1, totals['reportable_keys']):.1f}%)",
         f"- Confidence classes: FORMAT {candidate_classes['format']}, CONTEXT {candidate_classes['context']}, "
         f"LOW {candidate_classes['low']} — verified by class: {candidate_classes['verified_by_class']}",
         f"- NOT_CHECKED reasons: {dict(nc_reasons)}",
         f"- Rule re-validation against leakhound v{rv.version}: {len(stale_keys)} stale keys "
         f"({stale_findings} findings) removed",
         f"- Classic-provider credentials, verified: {dict(classic_rank)}",
         f"- ALIVE*: **{len(alive)}** (WITH_BALANCE / ZERO_BALANCE / unknown-balance)",
         "", "## Surface × verdict matrix (LLM-tier findings)", "",
         "| lane | targets | candidates | repos | " + " | ".join(name for name, _ in sorted(VERDICT_RANK.items(), key=lambda x: -x[1])) + " |",
         "|---|---|---|---|" + "---|" * len(VERDICT_RANK)]
    for l, s in sorted(lanes_out.items()):
        L.append("| " + " | ".join([l, str(s["targets_scanned"]), str(s["candidate_findings"]),
                                    str(len(s["repos"]))] +
                                   [str(s["verdicts"].get(v, 0)) for v, _ in sorted(VERDICT_RANK.items(), key=lambda x: -x[1])]) + " |")

    L += ["", "## Auto-revocation gap — partner vs non-partner providers", "",
          f"Partner status: {PARTNER_SOURCE}. Key-level 95% CIs are Wilson; "
          "p is the two-sided Fisher exact test.", "",
          "| scope | group | ALIVE* | DEAD | live rate | 95% CI | Fisher p |", "|---|---|---|---|---|---|---|"]
    for scope, t in scopes.items():
        for g in ("partner", "non_partner"):
            b = t[g]
            L.append(f"| {scope} | {g.replace('_', ' ')} | {b['alive']} | {b['dead']} | {b['live_rate_pct']}% | "
                     f"{b['ci95_pct'][0]}–{b['ci95_pct'][1]}% | {fmt_p(t['fisher_two_sided_p'])} |")
    rl = s_llm["repository_level"]
    L += [""]
    for g in ("partner", "non_partner"):
        b = rl[g]
        L.append(f"- {g.replace('_', ' ')} — repository-level unit: {b['alive']} of {b['alive'] + b['dead']} "
                 f"repository–group units have a live key ({b['live_rate_pct']}%, CI {b['ci95_pct'][0]}–"
                 f"{b['ci95_pct'][1]}%)")
    L += [f"- Repository-level Fisher p = {fmt_p(rl['fisher_two_sided_p'])}",
          f"- Unclassified verified LLM keys (provider not in the GitHub pattern list mapping): "
          f"{partner_analysis['unclassified_verified_llm_keys']}", "",
          "Per-provider breakdown (distinct verified keys):", "",
          "| provider | tier | partner | ALIVE* | DEAD | live rate | 95% CI |", "|---|---|---|---|---|---|---|"]
    for p, d in partner_analysis["per_provider"].items():
        dead = d["verdicts"].get("DEAD", 0)
        if d["alive"] + dead == 0:
            continue
        b = rate_block(d["alive"], dead)
        L.append(f"| {p} | {d['tier']} | {PARTNER_LABEL[d['partner']]} | "
                 f"{d['alive']} | {dead} | {b['live_rate_pct']}% | {b['ci95_pct'][0]}–{b['ci95_pct'][1]}% |")
    L += ["", "### Leak decay — dead rate by year of first public introduction (LLM tier, verified)", "",
          "| year introduced | DEAD | ALIVE* | dead rate | 95% CI |", "|---|---|---|---|---|"]
    for yr, d0 in decay_analysis.items():
        L.append(f"| {yr} | {d0['dead']} | {d0['alive']} | {d0['dead_rate_pct']}% | "
                 f"{d0['ci95_pct'][0]}–{d0['ci95_pct'][1]}% |")
    n_live_llm = sum(d0["alive"] for d0 in decay_analysis.values())
    L += ["", f"(First-seen date known for {dated} of {dated + undated} verified keys. This is a cohort table, "
          "not a decay curve: it shows where the "
          f"{n_live_llm} live LLM keys sit by year of introduction, and cohort rates rest on that few events.)"]
    if alive:
        L += ["", "## ALIVE keys (masked — full values in restricted findings.json only)", "",
              "| provider | key (masked) | verdict | days since first commit | locations |",
              "|---|---|---|---|---|"]
        for e in alive:
            locs = "; ".join(f"{l['repo']} `{l['file']}:{l['line']}` ({l['lane']}, {str(l['date'])[:10]})"
                             for l in sorted(e["locations"], key=lambda l: (l["_dt"] is None,
                                                                            l["_dt"] or now))[:4])
            L.append(f"| {e['provider']} | `{e['mask']}` | {e['verdict']} | {e['days_since_first_commit']} | {locs} |")
        L += ["", f"Exposure (days since first commit, dated keys n={exposure['n_dated']}/{exposure['n_keys']}): "
              f"median {exposure['median']}, range {exposure['min']}–{exposure['max']}. A repository may have "
              "been private before, so this is an upper bound on public exposure."]
    if bl_n:
        L += ["", "## Directed vs baseline (methodology)", "",
              f"- baseline-random ({LANE_DESCRIPTIONS['baseline-random']}): "
              f"{baseline_out['repos_with_llm_candidate']}/{bl_n} repositories had >=1 LLM candidate "
              f"({100.0 * baseline_out['repos_with_llm_candidate'] / bl_n:.1f}%, CI "
              f"{baseline_out['ci95_pct']['with_llm_candidate'][0]}–{baseline_out['ci95_pct']['with_llm_candidate'][1]}%) "
              f"— candidates: {baseline_out['candidates']}",
              f"- format-valid candidates only (allowlist-excluded): "
              f"{baseline_out['repos_with_format_valid_candidate']}/{bl_n} repositories "
              f"({100.0 * baseline_out['repos_with_format_valid_candidate'] / bl_n:.1f}%, CI "
              f"{baseline_out['ci95_pct']['with_format_valid_candidate'][0]}–"
              f"{baseline_out['ci95_pct']['with_format_valid_candidate'][1]}%), "
              f"{baseline_out['format_valid_candidates']} candidates",
              f"- verified baseline keys: {baseline_out['verdicts']} — 0 alive "
              f"(one-sided exact 95% upper bound {baseline_out.get('alive_keys_exact_95_upper_pct')}% of repositories)",
              "- directed lanes (code-search-derived) are intentionally candidate-enriched; "
              "prevalence claims must use the baseline number, discovery yield uses directed lanes."]
    if excluded:
        L += ["", "## Excluded from study totals", "",
              "- Tool-validation scans are not measurements: " + "; ".join(
                  f"{l}: {x['targets']} targets, {len(x['llm_keys'])} distinct LLM keys"
                  for l, x in sorted(excluded.items())) + "."]
    L += ["", "## Notes", "",
          "- Verification read-only + mutated bogus-value control; ALIVE requires contrast.",
          "- Full key values live ONLY in per-lane findings.json (restricted dataset).",
          "- Regenerate after each wave: `python3 -I combine.py`."]
    (base / "COMBINED-SUMMARY.md").write_text("\n".join(L))
    try:
        tdir = export_csv(base, lanes_out, totals, list(keys.values()), alive, partner_analysis, decay_analysis, baseline_out)
        print(f"[combine] csv tables: {tdir}")
    except Exception as e:
        print(f"[combine][warn] csv export failed: {e}", file=sys.stderr)
    print(f"[combine] lanes={len(lane_stats)} distinct_llm_keys={len(llm_keys)} verified={len(verified_llm)} alive={len(alive)}")
    print(f"[combine] partner (llm tier): {s_llm['partner']['alive']}/{s_llm['partner']['alive'] + s_llm['partner']['dead']} "
          f"vs non-partner {s_llm['non_partner']['alive']}/{s_llm['non_partner']['alive'] + s_llm['non_partner']['dead']} "
          f"({s_llm['non_partner']['live_rate_pct']}%), Fisher p={fmt_p(s_llm['fisher_two_sided_p'])}")
    print(f"[combine] wrote {base/'COMBINED-SUMMARY.md'} + {base/'combined.json'}")


if __name__ == "__main__":
    main()
