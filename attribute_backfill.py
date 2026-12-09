#!/usr/bin/env python3
"""
attribute_backfill.py — first-seen dates for findings the scanner left undated.

Early leakhound builds attributed at most 300 blobs per repository, picked in
set-iteration order, so large repositories carry verified keys with no
first-seen commit. This re-clones (bare, hardened env, nothing executed) only
the repositories that still own an undated verified key, runs the single-pass
attribution, and writes a sidecar that combine.py merges into the locations.
No scanning for new keys and no verification calls; values are only ever used
as dictionary keys.

Run:  python3 -I attribute_backfill.py [--base ../leakhound-out] [--workers 2]
"""

from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import shutil
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

TOOL = Path(__file__).resolve().parent / "leakhound.py"
MAX_COMMITS = 300_000  # same commit window the scans used


def load_tool():
    spec = importlib.util.spec_from_file_location("lh", str(TOOL))
    lh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lh)
    lh.GIT_ENV = lh.harden_env()
    return lh


def undated(base: Path) -> dict:
    """repo -> {blob_sha} for verified keys that have no valid date anywhere."""
    info = {}  # (provider, value, tier) -> [dates, {(repo, blob_sha)}]
    patterns = [str(base / "*" / "findings.json"), str(base / "*" / "*" / "findings.json")]
    for fj in sorted({f for pat in patterns for f in glob.glob(pat)}):
        try:
            data = json.loads(Path(fj).read_text(encoding="utf-8"))
        except Exception:
            continue
        repo = data.get("target", {}).get("url", fj)
        if "github.com/" in repo and "gist" not in repo:
            repo = repo.split("github.com/")[1].replace(".git", "")
        for f in data.get("findings", []):
            verdict = (f.get("verified") or {}).get("verdict") or ""
            if not (verdict == "DEAD" or verdict.startswith("ALIVE")):
                continue
            dates, pairs = info.setdefault((f["provider"], f["value"], f.get("tier", "classic")),
                                           ([], set()))
            dates.append(((f.get("first_seen") or {}).get("date")) or "")
            if f.get("blob_sha"):
                pairs.add((repo, f["blob_sha"]))
    need = {}
    for dates, pairs in info.values():
        if not any(d and d != "?" for d in dates):
            for repo, sha in pairs:
                need.setdefault(repo, set()).add(sha)
    return need


def attribute_repo(lh, repo: str, shas: set, work: str):
    target = lh.parse_target(f"https://github.com/{repo}.git")
    try:
        bare = lh.bare_clone(target, work, include_prs=True)
    except Exception as e:
        return repo, None, f"clone failed ({type(e).__name__})"
    try:
        attr = lh.attribute_commits(bare, shas, max_commits=MAX_COMMITS)
    finally:
        shutil.rmtree(bare, ignore_errors=True)
    # committer identity is not needed for any analysis — keep sha + date only
    return repo, {s: {"sha": a["sha"], "date": a["date"]} for s, a in attr.items()}, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=str(Path(__file__).resolve().parent.parent / "leakhound-out"))
    ap.add_argument("--workers", type=int, default=2)
    args = ap.parse_args()
    base = Path(args.base).resolve()
    out = base / "attribution-backfill.json"

    need = undated(base)
    print(f"[backfill] undated verified keys span {len(need)} repositories, "
          f"{sum(len(s) for s in need.values())} blobs", flush=True)

    lh = load_tool()
    side = {}
    if out.exists():
        try:
            side = json.loads(out.read_text(encoding="utf-8")).get("repos", {})
        except Exception:
            side = {}
    work = tempfile.mkdtemp(prefix="lh-backfill-")
    done = failed = 0
    try:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
            futs = {ex.submit(attribute_repo, lh, repo, shas, work): repo
                    for repo, shas in sorted(need.items())}
            for fut in as_completed(futs):
                repo, got, err = fut.result()
                if got is None:
                    failed += 1
                    print(f"[backfill] {repo}: {err}", flush=True)
                    continue
                side.setdefault(repo, {}).update(got)
                done += sum(1 for s in need[repo] if s in got)
                print(f"[backfill] {repo}: wanted={len(need[repo])} resolved="
                      f"{sum(1 for s in need[repo] if s in got)}", flush=True)
                time.sleep(2)
    finally:
        shutil.rmtree(work, ignore_errors=True)

    out.write_text(json.dumps({"generated_at": datetime.now(timezone.utc).isoformat(),
                               "note": "first-seen sidecar from attribute_backfill.py (sha + date only)",
                               "repos": side}, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[backfill] blobs resolved this run: {done} | repositories failed: {failed} | "
          f"sidecar repositories: {len(side)} -> {out}", flush=True)


if __name__ == "__main__":
    main()
