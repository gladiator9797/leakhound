#!/usr/bin/env python3
"""
track_alive.py — daily timepoints for verified-live credentials.

Re-verifies every credential that was ever ALIVE in a lane dataset (read-only
whoami + mutated bogus-value control) and appends one JSON timepoint per run to
leakhound-out/alive-tracking.json. revocation_curve.py turns the series into the
"still live until <date>" evidence trail and, once disclosures are logged, into
time-to-revoke.

Each observation is ALIVE, REVOKED or INCONCLUSIVE. A key counts as REVOKED only
when the endpoint demonstrably still validates (it rejects the mutated control)
and answers the key exactly like an invalid one (401). Network errors, rate
limits, 404 (endpoint gone) and 403 (possibly a WAF block) are INCONCLUSIVE, so
an outage is never mistaken for a revocation. A dropped request or a rate limit
is retried once before it is called INCONCLUSIVE.

All read-only. No completions/inference calls. Values never printed or written.

Run:  python3 -I track_alive.py             # one timepoint
      python3 -I track_alive.py --selftest  # offline classification tests
"""

from __future__ import annotations

import argparse
import glob
import importlib.util
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
TOOL = Path(__file__).resolve().parent / "leakhound.py"
DELAY = 0.7
RETRY_DELAY = 4.0
URL_RX = re.compile(r"https?://\S+")
# the Zhipu usage endpoint no longer exists; asking it daily proves nothing
BALANCE_SKIP = {"zhipu"}


def load_tool():
    spec = importlib.util.spec_from_file_location("lh", str(TOOL))
    lh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lh)
    return lh


def classify(lh, vid: str, st: int, body: bytes, stn: int, bodyn: bytes) -> str:
    """One observation: ALIVE, REVOKED or INCONCLUSIVE (see module docstring)."""
    if st == 0:
        return "INCONCLUSIVE"
    ctrl_neg = lh._neg(vid, stn, bodyn)
    if 200 <= st < 300:
        rx = lh.NEG_BODY_RX.get(vid)
        body_rejected = bool(rx and rx.search(body.decode(errors="replace")))
        return "INCONCLUSIVE" if not ctrl_neg else ("REVOKED" if body_rejected else "ALIVE")
    return "REVOKED" if (st == 401 and ctrl_neg) else "INCONCLUSIVE"


def sanitize_error(e: Exception, key: str) -> str:
    return URL_RX.sub("<url>", str(e).replace(key, "<redacted>"))[:80]


def probe(lh, vid: str, key: str, checks=None, balance_fn="default", retry_delay=RETRY_DELAY):
    """-> (state, http, balance). balance is a masked detail string or None.
    balance_fn=None skips the balance step (offline tests). A dropped request or
    a rate limit (0 / 429) gets one retry before the observation is called
    INCONCLUSIVE — a transport failure is evidence of nothing."""
    checks = checks or lh.CHECKS
    for attempt in (1, 2):
        try:
            st, body = checks[vid](key)
            stn, bodyn = checks[vid](lh.mutate(key))
        except Exception as e:
            return "INCONCLUSIVE", f"error: {sanitize_error(e, key)}", None
        if attempt == 1 and (0 in (st, stn) or 429 in (st, stn)):
            time.sleep(retry_delay)
            continue
        break
    state = classify(lh, vid, st, body, stn, bodyn)
    balance = None
    if state == "ALIVE" and vid not in BALANCE_SKIP and balance_fn is not None:
        try:
            credit, detail = (lh.check_balance if balance_fn == "default" else balance_fn)(vid, key, body)
            if credit is not None or detail:
                balance = f"credit={'yes' if credit else 'no'} | {detail}" if credit is not None else "credit unknown"
        except Exception:
            pass
    return state, f"{st}/{stn}" + (" (after retry)" if attempt == 2 else ""), balance


def live_credentials(base: Path, rv: dict) -> dict:
    """(verify_id, value) -> {provider, mask, repo} for every credential that was
    ALIVE in any lane dataset. Values stay in memory as dictionary keys."""
    creds = {}
    patterns = [str(base / "*" / "findings.json"), str(base / "*" / "*" / "findings.json")]
    for fj in sorted({f for pat in patterns for f in glob.glob(pat)}):
        try:
            data = json.loads(Path(fj).read_text(encoding="utf-8"))
        except Exception:
            continue
        repo = data.get("target", {}).get("url", "").split("github.com/")[-1].replace(".git", "")
        for f in data.get("findings", []):
            if not str((f.get("verified") or {}).get("verdict", "")).startswith("ALIVE"):
                continue
            vid = rv.get(f["rule"])
            if vid:
                creds.setdefault((vid, f["value"]), {"provider": f["provider"],
                                                     "mask": f.get("value_masked") or "…",
                                                     "repo": repo})
    return creds


def timepoint(lh, creds: dict, checks=None, delay: float = DELAY, retry_delay: float = RETRY_DELAY) -> dict:
    tp = {"timestamp": datetime.now(timezone.utc).isoformat(), "checked": 0, "alive": 0,
          "revoked": 0, "inconclusive": 0, "entries": []}
    for (vid, key), meta in sorted(creds.items(), key=lambda kv: (kv[1]["provider"], kv[1]["mask"])):
        state, http, balance = probe(lh, vid, key, checks, balance_fn=None if checks else "default",
                                     retry_delay=retry_delay)
        tp["checked"] += 1
        tp[state.lower()] += 1
        entry = {"provider": meta["provider"], "mask": meta["mask"], "repo": meta["repo"],
                 "state": state, "http": http}
        if balance:
            entry["balance"] = balance
        tp["entries"].append(entry)
        if state != "INCONCLUSIVE" or not http.startswith("error"):
            time.sleep(delay)
    return tp


def selftest(lh) -> int:
    ok = True

    def check(name, got, want):
        nonlocal ok
        ok &= got == want
        print(f"[selftest] classify {name:34s} -> {got:13s} {'OK' if got == want else 'FAIL (want ' + want + ')'}")

    v = "deepseek"
    check("200 real / 401 control", classify(lh, v, 200, b"{}", 401, b""), "ALIVE")
    check("401 real / 401 control", classify(lh, v, 401, b"{}", 401, b""), "REVOKED")
    check("401 real / control unreachable", classify(lh, v, 401, b"{}", 0, b""), "INCONCLUSIVE")
    check("404 real / 404 control (endpoint gone)", classify(lh, v, 404, b"{}", 404, b""), "INCONCLUSIVE")
    check("403 real / 403 control (WAF block?)", classify(lh, v, 403, b"{}", 403, b""), "INCONCLUSIVE")
    check("200 real / 200 control (no validation)", classify(lh, v, 200, b"{}", 200, b""), "INCONCLUSIVE")
    check("network error", classify(lh, v, 0, b"", 401, b""), "INCONCLUSIVE")
    check("429 rate limited", classify(lh, v, 429, b"{}", 401, b""), "INCONCLUSIVE")
    check("500 provider outage", classify(lh, v, 500, b"{}", 401, b""), "INCONCLUSIVE")
    check("slack ok:false / control ok:false", classify(lh, "slack", 200, b'{"ok":false}', 200, b'{"ok":false}'), "REVOKED")
    check("slack ok:true / control ok:false", classify(lh, "slack", 200, b'{"ok":true}', 200, b'{"ok":false}'), "ALIVE")

    key = "sk-" + "a1" * 16

    def boom(_):
        raise OSError(f"request failed https://api.example.test/x?key={key} trailing")

    state, http, _ = probe(lh, v, key, {v: boom})
    leaked = key[:8] in http or "example.test" in http
    ok &= state == "INCONCLUSIVE" and not leaked
    print(f"[selftest] error detail sanitized                -> {'OK' if not leaked else 'FAIL: ' + http}")
    fake = {v: (lambda k: (200, b"{}") if k == key else (401, b"{}"))}
    tp = timepoint(lh, {(v, key): {"provider": "DeepSeek", "mask": "sk-…", "repo": "o/r"}}, fake, delay=0, retry_delay=0)
    ok &= tp["alive"] == 1 and key not in json.dumps(tp)
    print(f"[selftest] timepoint via stub, value never written   -> {'OK' if tp['alive'] == 1 and key not in json.dumps(tp) else 'FAIL'}")

    # transport failures: one dropped request is retried, a dead transport stays INCONCLUSIVE
    seq = iter([(0, b""), (401, b""), (200, b"{}"), (401, b"{}")])
    state, http, _ = probe(lh, v, key, {v: (lambda k: next(seq))}, retry_delay=0)
    ok &= state == "ALIVE" and "after retry" in http
    print(f"[selftest] dropped request retried once             -> {'OK' if state == 'ALIVE' and 'after retry' in http else 'FAIL: ' + state + ' ' + http}")
    calls = []
    state, http, _ = probe(lh, v, key, {v: (lambda k: (calls.append(k) or (0, b"")))}, retry_delay=0)
    ok &= state == "INCONCLUSIVE" and len(calls) == 4
    print(f"[selftest] dead transport: INCONCLUSIVE after 1 retry -> {'OK' if state == 'INCONCLUSIVE' and len(calls) == 4 else 'FAIL: ' + state + ' ' + str(len(calls))}")
    print("[selftest] " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=str(BASE / "leakhound-out"))
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    lh = load_tool()
    if args.selftest:
        return selftest(lh)

    base = Path(args.base).resolve()
    out = base / "alive-tracking.json"
    rv = {r["id"]: r["verify"] for r in lh.compile_rules(None) if r.get("verify")}
    creds = live_credentials(base, rv)
    if not creds:
        print("[track] no verified-live credential found in the dataset — nothing to track")
        return 0
    tp = timepoint(lh, creds)
    history = []
    if out.exists():
        try:
            history = json.loads(out.read_text(encoding="utf-8"))
        except Exception:
            history = []
    history.append(tp)
    out.write_text(json.dumps(history, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[track] {tp['timestamp'][:19]}Z checked={tp['checked']} alive={tp['alive']} "
          f"revoked={tp['revoked']} inconclusive={tp['inconclusive']} (timepoints: {len(history)})")
    for e in tp["entries"]:
        if e["state"] != "ALIVE":
            print(f"[track]   {e['state']:12s} {e['provider']} {e['mask']} [{e['http']}]")
    print(f"[track] -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
