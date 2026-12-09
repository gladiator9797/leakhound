#!/usr/bin/env python3
"""
leakhound sweep — research wave driver for authorized secret-prevalence studies.

Methodology (NDSS'19 "How Bad Can It Git?" style, adapted to LLM keys):
  1. Candidate pool: GitHub CODE SEARCH for LLM key literals / env-var names
     (default branch only; several queries, paginated, rate-limit polite).
  2. Filter: drop forks, oversized repos; random-seeded sample (reproducible).
  3. Scan: leakhound per repo — bare clone, FULL history, format+context rules,
     in-memory zip scan, hard caps.
  4. Verify: read-only whoami endpoints ONLY, every ALIVE requires a mutated
     bogus-value control (contrast). No completions/inference calls, ever.
  5. Aggregate: prevalence per provider, masked summary. Full values stay in the
     local findings.json dataset — handle as restricted research data; never
     publish, commit, or use credentials. Disclose live findings to the provider.

Run:  python3 -I sweep.py --out ../leakhound-out/wave1 --sample 120
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

TOOL = Path(__file__).resolve().parent / "leakhound.py"

# High-yield directed queries: env-var names in committed .env files + key literals in code
QUERIES = [
    "OPENROUTER_API_KEY path:.env",
    "sk-or-v1- path:.env",
    "sk-or-v1- language:Python",
    "sk-or-v1- language:JavaScript",
    "ANTHROPIC_API_KEY path:.env",
    "sk-ant-api03- language:Python",
    "GROQ_API_KEY path:.env",
    "gsk_ path:.env",
    "GOOGLE_API_KEY path:.env",
    "AIza path:.env",
    "DEEPSEEK_API_KEY path:.env",
    "OPENAI_API_KEY path:.env",
]

# Extended query families (wave2+): more providers, more file surfaces, more languages
QUERIES_WAVE2 = [
    "sk-or-v1- language:TypeScript",
    "OPENROUTER_API_KEY language:Python",
    "OPENAI_API_KEY path:.env.local",
    "OPENAI_API_KEY path:.env.production",
    "sk-proj- path:.env",
    "MISTRAL_API_KEY path:.env",
    "XAI_API_KEY path:.env",
    "FIREWORKS_API_KEY path:.env",
    "TOGETHER_API_KEY path:.env",
    "COHERE_API_KEY path:.env",
    "ZHIPUAI_API_KEY path:.env",
    "MOONSHOT_API_KEY path:.env",
    "gsk_ language:Python",
    "sk-ant-api03- language:JavaScript",
]

# Wave3: Claude/Kimi/GLM/Qwen/Doubao/ERNIE/Hunyuan/StepFun/SiliconFlow/AI21 … env surfaces + key literals
QUERIES_WAVE3 = [
    "CLAUDE_API_KEY path:.env",
    "ANTHROPIC_API_KEY sk-ant",
    "KIMI_API_KEY path:.env",
    "MOONSHOT_API_KEY path:.env",
    "DASHSCOPE_API_KEY path:.env",
    "QWEN_API_KEY path:.env",
    "DASHSCOPE path:.env",
    "ARK_API_KEY path:.env",
    "DOUBAO_API_KEY path:.env",
    "MINIMAX_API_KEY path:.env",
    "STEPFUN_API_KEY path:.env",
    "SILICONFLOW_API_KEY path:.env",
    "YI_API_KEY path:.env",
    "LINGYI_API_KEY path:.env",
    "ERNIE_API_KEY path:.env",
    "QIANFAN path:.env",
    "HUNYUAN_API_KEY path:.env",
    "TENCENT_API_KEY path:.env",
    "AI21_API_KEY path:.env",
    "PERPLEXITY_API_KEY path:.env",
    "pplx- path:.env",
    "xai- path:.env",
    "csk- path:.env",
    "fw_ path:.env",
]

SEARCH_MIN_INTERVAL = 6.5   # code search secondary rate limit ~10/min
SEARCH_SLEEP_ON_403 = 25.0


def gh_api_json(args, timeout=60):
    p = subprocess.run(["gh", "api", "-X", "GET"] + args,
                       capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        return None
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        return None


def harvest(out_dir: Path, pages_per_query: int, queries=None) -> list[str]:
    pool, qmeta = {}, []
    last_call = 0.0
    for q in (queries or QUERIES):
        total, contributed = 0, 0
        for page in range(1, pages_per_query + 1):
            wait = SEARCH_MIN_INTERVAL - (time.monotonic() - last_call)
            if wait > 0:
                time.sleep(wait)
            data = gh_api_json(["search/code", "-f", f"q={q}",
                                "-f", "per_page=100", "-f", f"page={page}"])
            last_call = time.monotonic()
            if not isinstance(data, dict) or "items" not in data:
                print(f"[sweep] query {q!r} page {page}: throttled/failed — backing off", flush=True)
                time.sleep(SEARCH_SLEEP_ON_403)
                data = gh_api_json(["search/code", "-f", f"q={q}",
                                    "-f", "per_page=100", "-f", f"page={page}"])
                last_call = time.monotonic()
                if not isinstance(data, dict):
                    break
            total = data.get("total_count", total)
            for it in data.get("items", []):
                name = (it.get("repository") or {}).get("full_name")
                if name and name not in pool:
                    pool[name] = q
                    contributed += 1
            if len(data.get("items", [])) < 100:
                break
        qmeta.append({"query": q, "total_count": total, "pages": pages_per_query,
                      "new_repos_contributed": contributed})
        print(f"[sweep] {q!r}: total_count={total} new_repos={contributed} pool={len(pool)}", flush=True)
    (out_dir / "queries.json").write_text(json.dumps(qmeta, indent=2))
    names = sorted(pool)
    (out_dir / "pool.txt").write_text("\n".join(names))
    return names


def harvest_gists(out_dir: Path, pages: int) -> list[str]:
    """Public gists as full-URL scan targets — every gist is its own git repo with history."""
    names = []
    for page in range(1, pages + 1):
        d = gh_api_json(["gists/public", "-f", "per_page=100", "-f", f"page={page}"])
        if not isinstance(d, list):
            print(f"[sweep] gists page {page}: throttled — backoff", flush=True)
            time.sleep(20)
            d = gh_api_json(["gists/public", "-f", "per_page=100", "-f", f"page={page}"])
            if not isinstance(d, list):
                break
        for g in d:
            if g.get("id"):
                names.append(f"https://gist.github.com/{g['id']}.git")
        print(f"[sweep] gists page {page}: +{len(d)} (total {len(names)})", flush=True)
        if len(d) < 100:
            break
        time.sleep(1.5)
    (out_dir / "gists.txt").write_text("\n".join(names))
    return names

def harvest_artifacts(out_dir: Path, repos: list[str], max_per_repo=6, cap_mb=150) -> list[str]:
    """Release assets + GitHub Actions artifacts (the vault skill's 'real leak surface':
    secrets inlined into builds and republished as downloadable archives)."""
    adir = out_dir / "downloads"
    adir.mkdir(parents=True, exist_ok=True)
    files = []
    zipext = (".zip", ".jar", ".war", ".apk", ".ipa", ".whl", ".nupkg")
    for repo in repos:
        rdir = adir / safe_name(repo)
        rdir.mkdir(parents=True, exist_ok=True)
        try:
            rels = gh_api_json(["repos/" + repo + "/releases", "-f", "per_page=5"]) or []
            for rel in rels:
                for a in (rel.get("assets") or []):
                    url, name, size = a.get("browser_download_url"), a.get("name", ""), int(a.get("size") or 0)
                    if not url or size > cap_mb * 1024 * 1024 or not name.lower().endswith(zipext):
                        continue
                    dest = rdir / name
                    if not dest.exists():
                        subprocess.run(["curl", "-sL", "--max-filesize", str(cap_mb * 1024 * 1024),
                                        "-o", str(dest), url], timeout=300,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    if dest.exists() and dest.stat().st_size > 512:
                        files.append(str(dest))
        except Exception:
            pass
        try:
            arts = gh_api_json(["repos/" + repo + "/actions/artifacts", "-f", "per_page=30"]) or {}
            n = 0
            for a in (arts.get("artifacts") or []):
                if n >= max_per_repo:
                    break
                if a.get("expired"):
                    continue
                url = a.get("archive_download_url")
                if not url:
                    continue
                dest = rdir / f"{a.get('name', 'artifact')}-{a.get('id')}.zip"
                if not dest.exists():
                    with open(dest, "wb") as fh:
                        subprocess.run(["gh", "api", url], stdout=fh,
                                       stderr=subprocess.DEVNULL, timeout=600)
                if dest.exists() and dest.stat().st_size > 512 and dest.read_bytes()[:1] != b"{":
                    files.append(str(dest))
                elif dest.exists():
                    dest.unlink()  # expired artifact -> tiny JSON body
                n += 1
        except Exception:
            pass
        try:
            runs = gh_api_json(["repos/" + repo + "/actions/runs", "-f", "per_page=5"]) or {}
            for run in (runs.get("workflow_runs") or [])[:3]:
                rid = run.get("id")
                if not rid:
                    continue
                dest = rdir / f"runlogs-{rid}.zip"
                if dest.exists() and dest.stat().st_size > 512 and dest.read_bytes()[:1] != b"{":
                    files.append(str(dest))
                    continue
                with open(dest, "wb") as fh:
                    subprocess.run(["gh", "api", f"repos/{repo}/actions/runs/{rid}/logs"],
                                   stdout=fh, stderr=subprocess.DEVNULL, timeout=600)
                if dest.exists() and dest.stat().st_size > 512 and dest.read_bytes()[:1] != b"{":
                    files.append(str(dest))
                elif dest.exists():
                    dest.unlink()  # expired / action_required -> tiny JSON body (vault skill)
        except Exception:
            pass
        time.sleep(0.3)
    (out_dir / "artifact_files.txt").write_text("\n".join(files))
    print(f"[sweep] artifacts harvested: {len(files)} files from {len(repos)} repos", flush=True)
    return files

def scan_file(path: str, out_dir: Path, timeout: int, delay: float) -> dict:
    d = out_dir / safe_name(path)
    d.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-I", str(TOOL), path, "--scan-file",
           "--out", str(d), "--verify-delay", str(delay)]
    t0 = time.monotonic()
    with open(d / "scan.log", "w") as lf:
        p = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, timeout=timeout + 120)
    return {"repo": path, "exit": p.returncode, "seconds": round(time.monotonic() - t0, 1)}

ISSUE_QUERIES = ["sk-or-v1- in:body", "sk-ant-api03 in:body", "AIzaSy in:body",
                 "ZHIPUAI_API_KEY in:body", "DASHSCOPE_API_KEY in:body"]

def harvest_issues(out_dir: Path, per_query=15) -> list[str]:
    """Issue/PR bodies are a first-class leak surface (people paste keys asking for help)."""
    idir = out_dir / "issues"
    idir.mkdir(parents=True, exist_ok=True)
    files = []
    for q in ISSUE_QUERIES:
        d = gh_api_json(["search/issues", "-f", f"q={q}", "-f", "per_page=30"])
        if not isinstance(d, dict):
            print(f"[sweep] issues query throttled — backoff", flush=True)
            time.sleep(20)
            d = gh_api_json(["search/issues", "-f", f"q={q}", "-f", "per_page=30"])
            if not isinstance(d, dict):
                continue
        for it in (d.get("items") or [])[:per_query]:
            repo = (it.get("repository_url") or "").split("repos/")[-1]
            num = it.get("number")
            if not repo or not num:
                continue
            full = gh_api_json(["repos/" + repo + "/issues/" + str(num)])
            body = (full or {}).get("body") or ""
            time.sleep(0.3)
            if len(body) < 12:
                continue
            dest = idir / f"{repo.replace('/', '--')}-{num}.txt"
            dest.write_text(body)
            files.append(str(dest))
        print(f"[sweep] issues {q!r}: +{min(len(d.get('items') or []), per_query)} (total {len(files)})", flush=True)
        time.sleep(7)
    (out_dir / "issue_files.txt").write_text("\n".join(files))
    return files

def harvest_recent(out_dir: Path, pages=3, since="2026-11-20", page_start=1) -> list[str]:
    """Unbiased baseline frame: the most recently created non-fork repositories under
    50 MB, newest first — no code-search bias. They are days to weeks old, so say so
    next to the per-repository prevalence number."""
    names = []
    for page in range(page_start, page_start + pages):
        d = gh_api_json(["search/repositories", "-f",
                         f"q=created:>{since} fork:false size:<50000",
                         "-f", "per_page=100", "-f", f"page={page}", "-f", "sort=created"])
        if not isinstance(d, dict):
            time.sleep(20)
            d = gh_api_json(["search/repositories", "-f",
                             f"q=created:>{since} fork:false size:<50000",
                             "-f", "per_page=100", "-f", f"page={page}", "-f", "sort=created"])
            if not isinstance(d, dict):
                break
        names += [it["full_name"] for it in d.get("items", []) if it.get("full_name")]
        if len(d.get("items", [])) < 100:
            break
        time.sleep(8)
    (out_dir / "recent_pool.txt").write_text("\n".join(names))
    print(f"[sweep] recent-repo pool: {len(names)} (created>{since})", flush=True)
    return names

def harvest_npm(out_dir: Path, per_keyword=8, cap_mb=20) -> list[str]:
    """npm packages are a real leak surface (vault skill): download latest tarballs of
    keyword-matched packages and scan them — keys ship inside published packages."""
    import urllib.parse
    import urllib.request
    KW = ["openai", "gpt-bot", "claude-api", "zhipuai", "qwen", "moonshot-kimi",
          "deepseek", "llm-agent", "ai-agent-cli", "chatgpt-wrapper"]
    ndir = out_dir / "npm"
    ndir.mkdir(parents=True, exist_ok=True)
    files, seen = [], set()
    for kw in KW:
        try:
            url = "https://registry.npmjs.org/-/v1/search?text=" + urllib.parse.quote(kw) + f"&size={per_keyword}"
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "leakhound-sweep/1.0"}), timeout=30) as r:
                d = json.loads(r.read().decode())
        except Exception as e:
            print(f"[sweep] npm search {kw!r}: {e}", flush=True)
            continue
        for obj in d.get("objects", []):
            pkg = obj.get("package") or {}
            name = pkg.get("name")
            if not name or name in seen:
                continue
            seen.add(name)
            try:
                pk = json.loads(urllib.request.urlopen(urllib.request.Request(
                    f"https://registry.npmjs.org/{urllib.parse.quote(name)}",
                    headers={"User-Agent": "leakhound-sweep/1.0"}), timeout=30).read().decode())
                latest = (pk.get("dist-tags") or {}).get("latest", "")
                tb = ((pk.get("versions") or {}).get(latest) or {}).get("dist", {}).get("tarball")
            except Exception:
                tb = None
            if not tb:
                continue
            dest = ndir / (name.replace("/", "--").replace("@", "") + ".tgz")
            if not dest.exists():
                subprocess.run(["curl", "-sL", "--max-filesize", str(cap_mb * 1024 * 1024),
                                "-o", str(dest), tb], timeout=180,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if dest.exists() and dest.stat().st_size > 256:
                files.append(str(dest))
        print(f"[sweep] npm kw {kw!r}: total tarballs {len(files)}", flush=True)
        time.sleep(1.0)
    (out_dir / "npm_files.txt").write_text("\n".join(files))
    return files

def harvest_hf(out_dir: Path, per_kw=6, max_files_per_ds=3, cap_mb=5) -> list[str]:
    """HuggingFace public datasets: conversation dumps / config dumps uploaded as 'data'.
    Raw file access needs no auth for public datasets."""
    import urllib.parse
    import urllib.request
    KW = ["chatgpt-conversations", "openai-config", "api-keys", "credentials", "llm-logs", "env-file"]
    hdir = out_dir / "hf"
    hdir.mkdir(parents=True, exist_ok=True)

    def get_json(u):
        with urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "leakhound-sweep/1.0"}), timeout=30) as r:
            return json.loads(r.read().decode())

    files = []
    for kw in KW:
        try:
            hits = get_json("https://huggingface.co/api/datasets?search=" + urllib.parse.quote(kw)
                            + f"&limit={per_kw}&sort=downloads")
        except Exception as e:
            print(f"[sweep] hf search {kw!r}: {e}", flush=True)
            time.sleep(3)
            continue
        for ds in hits:
            dsid = ds.get("id")
            if not dsid:
                continue
            try:
                tree = get_json(f"https://huggingface.co/api/datasets/{dsid}/tree/main")
            except Exception:
                continue
            n = 0
            for ent in tree:
                if n >= max_files_per_ds:
                    break
                path, size = ent.get("path", ""), int(ent.get("size") or 0)
                if ent.get("type") != "file" or size > cap_mb * 1024 * 1024:
                    continue
                if not path.lower().endswith((".json", ".jsonl", ".txt", ".csv", ".md",
                                              ".env", ".yaml", ".yml", ".py", ".js")):
                    continue
                dest = hdir / (dsid.replace("/", "--") + "--" + path.replace("/", "__"))
                if not dest.exists():
                    try:
                        with urllib.request.urlopen(urllib.request.Request(
                                f"https://huggingface.co/datasets/{dsid}/raw/main/{urllib.parse.quote(path)}",
                                headers={"User-Agent": "leakhound-sweep/1.0"}), timeout=60) as r:
                            dest.write_bytes(r.read())
                    except Exception:
                        continue
                if dest.exists() and dest.stat().st_size > 64:
                    files.append(str(dest))
                    n += 1
            time.sleep(0.4)
        print(f"[sweep] hf kw {kw!r}: total files {len(files)}", flush=True)
        time.sleep(1.0)
    (out_dir / "hf_files.txt").write_text("\n".join(files))
    return files

def repo_meta_graphql(names: list[str]) -> dict[str, dict]:
    """Batched metadata via GraphQL aliases — 80 repos/request instead of 600 REST calls
    (REST secondary rate limits trigger around sustained ~5 rps and cascade-fail)."""
    out: dict[str, dict] = {}
    B = 80
    for i in range(0, len(names), B):
        chunk = names[i:i + B]
        parts = []
        for j, full in enumerate(chunk):
            o, n = full.split("/", 1)
            parts.append(f'r{j}: repository(owner:{json.dumps(o)}, name:{json.dumps(n)})'
                         '{nameWithOwner isFork isArchived diskUsage pushedAt}')
        p = subprocess.run(["gh", "api", "graphql", "-f", "query=query{" + " ".join(parts) + "}"],
                           capture_output=True, text=True, timeout=90)
        if p.returncode != 0:
            print(f"[sweep] graphql batch {i//B}: {p.stderr.strip()[:200]}", flush=True)
            time.sleep(15)
            continue
        try:
            data = json.loads(p.stdout).get("data") or {}
        except json.JSONDecodeError:
            continue
        got = 0
        for j, full in enumerate(chunk):
            r = data.get(f"r{j}")
            if r and r.get("nameWithOwner"):
                out[full] = {"full_name": r["nameWithOwner"], "fork": bool(r.get("isFork")),
                             "size_kb": r.get("diskUsage") or 0,
                             "archived": bool(r.get("isArchived")),
                             "pushed_at": r.get("pushedAt", "")}
                got += 1
        print(f"[sweep] graphql batch {i//B}: {got}/{len(chunk)} repos", flush=True)
        time.sleep(2.0)
    return out


def pick_sample(pool, cap, size_cap_kb, seed, out_dir: Path) -> list[dict]:
    names = pool[:cap]
    metas = repo_meta_graphql(names)
    errors = len(names) - len(metas)
    metas = list(metas.values())
    ok = [m for m in metas if not m["fork"] and not m["archived"]
          and 0 < m["size_kb"] <= size_cap_kb]
    (out_dir / "pool.json").write_text(json.dumps(
        {"pool_size": len(pool), "meta_ok": len(metas), "meta_errors": errors,
         "eligible": len(ok), "seed": seed,
         "eligible_repos": sorted(m["full_name"] for m in ok)}, indent=2))
    return ok


def safe_name(repo: str) -> str:
    if "gist.github.com/" in repo:
        return "gist-" + repo.split("gist.github.com/")[1].replace(".git", "")
    return repo.replace("/", "-")

def scan_repo(repo: str, out_dir: Path, timeout: int, max_mb: int, delay: float,
              include_prs: bool = False, also_wiki: bool = False) -> dict:
    target_url = repo if "://" in repo else f"https://github.com/{repo}"
    d = out_dir / safe_name(repo)
    log = (d / "scan.log")
    d.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-I", str(TOOL), target_url,
           "--out", str(d), "--timeout", str(timeout), "--max-total-mb", str(max_mb),
           "--verify-delay", str(delay)]
    if include_prs:
        cmd.append("--include-prs")
    if also_wiki:
        cmd.append("--also-wiki")
    t0 = time.monotonic()
    with open(log, "w") as lf:
        p = subprocess.run(cmd, stdout=lf, stderr=subprocess.STDOUT, timeout=timeout + 120)
    return {"repo": repo, "exit": p.returncode, "seconds": round(time.monotonic() - t0, 1)}


def mask(v: str) -> str:
    return (v[:6] + "…" + v[-4:]) if len(v) > 12 else v[:2] + "…"


def aggregate(out_dir: Path, repos: list[str], seed: int, queries) -> dict:
    rows = []
    scanned = 0
    for repo in repos:
        fj = out_dir / safe_name(repo) / "findings.json"
        if not fj.exists():
            continue
        scanned += 1
        try:
            data = json.loads(fj.read_text())
        except Exception:
            continue
        label = ("gist:" + repo.split("gist.github.com/")[1].replace(".git", "")
                 if "gist.github.com/" in repo else repo)
        for f in data.get("findings", []):
            if f.get("tier") != "llm":
                continue
            v = (f.get("verified") or {})
            fs = f.get("first_seen") or {}
            rows.append({"repo": label, "provider": f["provider"], "rule": f["rule"],
                         "verdict": v.get("verdict", "NOT_CHECKED"),
                         "severity": f["severity"], "masked": f["value_masked"],
                         "loc": f"{f['file']}:{f['line']}", "commit": fs.get("sha", "?"),
                         "date": fs.get("date", "?"), "detail": (v.get("detail") or "")[:160]})
    from collections import Counter
    by_pv = Counter((r["provider"], r["verdict"]) for r in rows)
    alive = [r for r in rows if str(r["verdict"]).startswith("ALIVE")]
    summary = {
        "methodology": {"sample_size_target": len(repos), "repos_scanned": scanned,
                        "seed": seed, "queries": queries,
                        "verification": "read-only whoami + mutated bogus-value control",
                        "note": "code search indexes default branch; scan covered full history"},
        "llm_candidates": len(rows),
        "verdicts": {"ALIVE": len(alive),
                     "DEAD": sum(1 for r in rows if r["verdict"] == "DEAD"),
                     "UNVERIFIED": sum(1 for r in rows if r["verdict"] == "UNVERIFIED"),
                     "NOT_CHECKED": sum(1 for r in rows if r["verdict"] == "NOT_CHECKED")},
        "per_provider": {f"{p}/{v}": n for (p, v), n in sorted(by_pv.items())},
        "alive": alive,
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False))
    # masked human summary
    L = ["# leakhound wave summary (MASKED)", "",
         f"- Repos scanned: {scanned}/{len(repos)} (seed={seed})",
         f"- LLM candidates: {len(rows)} | ALIVE={len(alive)} DEAD={summary['verdicts']['DEAD']} "
         f"UNVERIFIED={summary['verdicts']['UNVERIFIED']} NOT_CHECKED={summary['verdicts']['NOT_CHECKED']}",
         "", "| provider | verdict | n |", "|---|---|---|"]
    for (p, v), n in sorted(by_pv.items()):
        L.append(f"| {p} | {v} | {n} |")
    if alive:
        L += ["", "## ALIVE (masked — full values only in local findings.json)", "",
              "| provider | key (masked) | repo | location | commit | response |",
              "|---|---|---|---|---|---|"]
        for r in alive:
            L.append(f"| {r['provider']} | `{r['masked']}` | {r['repo']} | `{r['loc']}` | "
                     f"{r['commit']} {r['date']} | {r['detail']} |")
        L += ["", "## Disclosure guidance", "",
              "Each ALIVE key belongs to a third party. Do not use it beyond the whoami check.",
              "Report to the provider's security contact for revocation (Google VRP for AIza,",
              "provider security email / security.txt for the rest), or the owning repo's maintainer.",
              "Prevalence numbers may be published; key values may not."]
    (out_dir / "SUMMARY.md").write_text("\n".join(L))
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True, help="wave output dir (masked summary + full dataset)")
    ap.add_argument("--sample", type=int, default=120, help="repos to scan this wave")
    ap.add_argument("--pages-per-query", type=int, default=3)
    ap.add_argument("--meta-cap", type=int, default=600, help="max repo metadata lookups")
    ap.add_argument("--repo-size-cap-kb", type=int, default=200000)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=600)
    ap.add_argument("--max-total-mb", type=int, default=128)
    ap.add_argument("--verify-delay", type=float, default=0.6)
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--repos-file", help="skip harvesting; scan repos from file (name per line)")
    ap.add_argument("--pool-file", help="skip code search; reuse harvested pool names file")
    ap.add_argument("--queries", choices=["wave1", "wave2", "wave3"], default="wave1",
                    help="query family (wave2 = extended providers; wave3 = Claude/Kimi/GLM/Qwen/… + cumulative)")
    ap.add_argument("--include-prs", action="store_true",
                    help="deep dive: also fetch GitHub PR head refs (refs/pull/*) per repo")
    ap.add_argument("--also-wiki", action="store_true",
                    help="deep dive: also scan each repo's <repo>.wiki.git")
    ap.add_argument("--surface", choices=["code", "gists", "artifacts", "issues", "recent", "npm", "hf"], default="code",
                    help="gists | artifacts (release+actions+logs) | issues (bodies) | recent (unbiased baseline) | npm (tarballs) | hf (datasets)")
    ap.add_argument("--gist-pages", type=int, default=3)
    ap.add_argument("--artifacts-repos", help="repos file to mine for release assets + Actions artifacts")
    ap.add_argument("--recent-since", default="2026-11-20", help="baseline sample: repos created after this date")
    ap.add_argument("--recent-page-start", type=int, default=1, help="search result page offset (extend pool beyond first 300)")
    ap.add_argument("--exclude-file", help="file with repo names to skip (previous waves, dorks)")
    args = ap.parse_args()

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.repos_file:
        repos = [l.strip() for l in open(args.repos_file) if l.strip() and not l.startswith("#")]
        pick = repos[:args.sample]
        seed_note = f"from {args.repos_file}"
    elif args.surface == "gists":
        gists = harvest_gists(out_dir, args.gist_pages)
        rng = random.Random(args.seed)
        pick = rng.sample(gists, min(len(gists), args.sample))
        seed_note = f"gists_pool={len(gists)}"
    elif args.surface == "artifacts":
        if not args.artifacts_repos:
            ap.error("--surface artifacts requires --artifacts-repos <repos file>")
        repos = [l.strip() for l in open(args.artifacts_repos) if l.strip() and not l.startswith("#")]
        pick = harvest_artifacts(out_dir, repos[:args.meta_cap])
        seed_note = f"artifact_files={len(pick)}"
    elif args.surface == "issues":
        pick = harvest_issues(out_dir, per_query=15)
        seed_note = f"issue_files={len(pick)}"
    elif args.surface == "recent":
        pool = harvest_recent(out_dir, pages=3, since=args.recent_since, page_start=args.recent_page_start)
        rng = random.Random(args.seed)
        pick = rng.sample(pool, min(len(pool), args.sample))
        seed_note = f"recent_pool={len(pool)}"
        (out_dir / "repos.txt").write_text("\n".join(pick))
    elif args.surface == "npm":
        pick = harvest_npm(out_dir, per_keyword=8)
        seed_note = f"npm_tarballs={len(pick)}"
    elif args.surface == "hf":
        pick = harvest_hf(out_dir, per_kw=6)
        seed_note = f"hf_files={len(pick)}"
    elif args.pool_file:
        pool = [l.strip() for l in open(args.pool_file) if l.strip() and not l.startswith("#")]
        print(f"[sweep] pool reused from {args.pool_file}: {len(pool)} repos", flush=True)
        eligible = pick_sample(pool, args.meta_cap, args.repo_size_cap_kb, args.seed, out_dir)
        rng = random.Random(args.seed)
        pick = rng.sample(eligible, min(len(eligible), args.sample))
        seed_note = f"pool={len(pool)} eligible={len(eligible)}"
        (out_dir / "repos.txt").write_text("\n".join(m["full_name"] for m in pick))
    else:
        queries = {"wave1": QUERIES, "wave2": QUERIES + QUERIES_WAVE2,
                   "wave3": QUERIES + QUERIES_WAVE2 + QUERIES_WAVE3}[args.queries]
        pool = harvest(out_dir, args.pages_per_query, queries)
        if args.exclude_file:
            excl = {l.strip() for l in open(args.exclude_file) if l.strip() and not l.startswith("#")}
            before = len(pool)
            pool = [n for n in pool if n not in excl]
            print(f"[sweep] excluded {before - len(pool)} repos from {args.exclude_file}", flush=True)
        eligible = pick_sample(pool, args.meta_cap, args.repo_size_cap_kb, args.seed, out_dir)
        rng = random.Random(args.seed)
        pick = rng.sample(eligible, min(len(eligible), args.sample))
        seed_note = f"pool={len(pool)} eligible={len(eligible)}"
        repos_file = out_dir / "repos.txt"
        repos_file.write_text("\n".join(m["full_name"] for m in pick))
    print(f"[sweep] sample={len(pick)} ({seed_note}) workers={args.workers}", flush=True)

    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        if args.surface in ("artifacts", "issues", "npm", "hf"):  # pick = local file paths
            futs = {ex.submit(scan_file, r, out_dir, args.timeout, args.verify_delay): r for r in pick}
        else:
            futs = {ex.submit(scan_repo, r["full_name"] if isinstance(r, dict) else r,
                              out_dir, args.timeout, args.max_total_mb, args.verify_delay,
                              args.include_prs, args.also_wiki): r
                    for r in pick}
        done = 0
        for fut in as_completed(futs):
            try:
                res = fut.result()
            except Exception as e:
                res = {"repo": str(futs[fut]), "exit": -1, "seconds": 0, "error": str(e)}
            results.append(res)
            done += 1
            print(f"[sweep] [{done}/{len(pick)}] {res['repo']} exit={res['exit']} ({res['seconds']}s)", flush=True)

    (out_dir / "scans.json").write_text(json.dumps(results, indent=2))
    summary = aggregate(out_dir, [r["repo"] for r in results], args.seed,
                        args.repos_file and "repos-file" or
                        {"wave1": QUERIES, "wave2": QUERIES + QUERIES_WAVE2,
                         "wave3": QUERIES + QUERIES_WAVE2 + QUERIES_WAVE3}[args.queries])
    v = summary["verdicts"]
    print(f"\n[sweep] DONE repos_scanned={summary['methodology']['repos_scanned']} "
          f"llm_candidates={summary['llm_candidates']} "
          f"ALIVE={v['ALIVE']} DEAD={v['DEAD']} UNVERIFIED={v['UNVERIFIED']}", flush=True)
    print(f"[sweep] summary: {out_dir/'SUMMARY.md'} | full dataset (restricted): {out_dir}/", flush=True)


if __name__ == "__main__":
    main()
