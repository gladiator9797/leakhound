#!/usr/bin/env python3
"""
track_alive.py — daily exposure-tracking timepoints for verified-live credentials.

Re-verifies every ALIVE credential found across all lane datasets (read-only
whoami + mutated bogus-value control) and appends one JSON timepoint per run
to leakhound-out/alive-tracking.json. The resulting time series is the
"still live until <date>" evidence trail for the disclosure and the paper.

All read-only. No completions/inference calls. Values never printed.

Run:  python3 -I track_alive.py           # one timepoint
"""

from __future__ import annotations

import glob
import importlib.util
import json
import time
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
TOOL = Path(__file__).resolve().parent / "leakhound.py"
OUT = BASE / "leakhound-out" / "alive-tracking.json"
DELAY = 0.7


def main():
    spec = importlib.util.spec_from_file_location("lh", str(TOOL))
    lh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lh)
    RV = {r["id"]: r.get("verify") for r in lh.RULES if r.get("verify")}

    creds = {}
    for fj in glob.glob(str(BASE / "leakhound-out" / "*" / "findings.json")) + \
              glob.glob(str(BASE / "leakhound-out" / "*" / "*" / "findings.json")):
        try:
            d = json.loads(open(fj, encoding="utf-8").read())
        except Exception:
            continue
        repo = d.get("target", {}).get("url", "").split("github.com/")[-1].replace(".git", "")
        for f in d.get("findings", []):
            v = (f.get("verified") or {}).get("verdict", "")
            if not str(v).startswith("ALIVE"):
                continue
            vid = RV.get(f["rule"])
            if vid:
                creds.setdefault((vid, f["value"]),
                                 {"provider": f["provider"], "mask": f["value_masked"], "repo": repo})

    tp = {"timestamp": datetime.now(timezone.utc).isoformat(), "checked": 0, "alive": 0, "entries": []}
    for (vid, key), meta in sorted(creds.items()):
        tp["checked"] += 1
        try:
            st, body = lh.CHECKS[vid](key)
            stn, _ = lh.CHECKS[vid](lh.mutate(key))
        except Exception as e:
            tp["entries"].append({"provider": meta["provider"], "mask": meta["mask"],
                                  "state": "ERROR", "detail": str(e)[:80]})
            time.sleep(DELAY)
            continue
        live = 200 <= st < 300 and stn in lh.NEG_STATUSES
        credit, bal = None, None
        if live and vid in lh.BALANCE_CHECKS:
            try:
                credit, bal = lh.check_balance(vid, key, body)
            except Exception:
                pass
        if live:
            tp["alive"] += 1
        state = "ALIVE" if live else f"CHANGED({st}/{stn})"
        entry = {"provider": meta["provider"], "mask": meta["mask"], "repo": meta["repo"],
                 "state": state}
        if credit is not None or bal is not None:
            entry["balance"] = f"credit={credit} | {bal}" if bal else "credit unknown"
        tp["entries"].append(entry)
        time.sleep(DELAY)

    history = []
    if OUT.exists():
        try:
            history = json.loads(OUT.read_text())
        except Exception:
            history = []
    history.append(tp)
    OUT.write_text(json.dumps(history, indent=2, ensure_ascii=False))
    print(f"[track] {tp['timestamp']} checked={tp['checked']} alive={tp['alive']} "
          f"→ {OUT} (timepoints: {len(history)})")


if __name__ == "__main__":
    main()
