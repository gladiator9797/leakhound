#!/usr/bin/env python3
"""
revocation_curve.py — time-to-revoke and still-live evidence from the tracking series.

Reads alive-tracking.json (track_alive.py timepoints), disclosure/disclosure-log.json
(the operator's ledger of what was sent when) and combined.json (first-seen dates), and
writes REVOCATION-CURVE.md plus two CSV tables: the long series (one row per credential
per timepoint) and the survival table for disclosed credentials by observation date.

Revocation is sticky and confirmed: the first REVOKED observation counts only once a
later timepoint, at least 12 hours on, observes REVOKED again; an ALIVE observation in
between resets it and is reported as a flip. A timepoint where nothing got a definitive
answer (machine offline, mass rate limit) is dropped.

Reads local files only; masks only, never key values.

Run:  python3 -I revocation_curve.py [--base ../leakhound-out]
      python3 -I revocation_curve.py --selftest
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median

CONFIRM_GAP = timedelta(hours=12)
DISCLOSED = {"sent", "acknowledged", "revoked"}


def _dt(s):
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except Exception:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _date(x):
    return f"{x:%Y-%m-%d}" if x else "—"


def _or_q(x):
    return "?" if x is None else x


def _yes(x):
    return "yes" if x else "no"


def normalize(state) -> str:
    s = str(state or "")
    return "ALIVE" if s.startswith("ALIVE") else ("REVOKED" if s == "REVOKED" else "INCONCLUSIVE")


def valid_timepoint(tp) -> bool:
    """False when nothing in the timepoint got a definitive answer."""
    return any(normalize(e.get("state")) != "INCONCLUSIVE" for e in tp.get("entries", []))


def revocation(obs):
    """obs: chronological [(ts, state)] -> (first_revoked_ts, confirm_ts, flips).

    confirm_ts is the observation that turned the first REVOKED into a confirmed
    revocation (>= CONFIRM_GAP later, no ALIVE in between), or None.
    """
    first = confirm = flips = None
    for ts, state in obs:
        if state == "REVOKED":
            if first is None:
                first = ts
            elif confirm is None and ts - first >= CONFIRM_GAP:
                confirm = ts
        elif state == "ALIVE" and first is not None:
            flips = (flips or 0) + 1
            first = confirm = None
    return first, confirm, flips or 0


def _sent_ts(entry: dict):
    return _dt(entry.get("sent_at")) if entry.get("status") in DISCLOSED else None


def analyze(tps, ledger, combined) -> dict:
    gen = _dt(combined.get("generated_at"))
    info = {(a["provider"], a["mask"]): a for a in combined.get("alive", [])}
    series, survival, dropped = defaultdict(list), [], 0

    for tp in tps:
        ts = _dt(tp.get("timestamp"))
        if ts is None or not valid_timepoint(tp):
            dropped += 1
            continue
        for e in tp.get("entries", []):
            k = (e.get("provider"), e.get("mask"))
            sent_ts = _sent_ts(ledger.get(k) or {})
            disclosed = bool(sent_ts and sent_ts <= ts)
            base = (info.get(k) or {}).get("days_since_first_commit")
            series[k].append({
                "ts": ts, "state": normalize(e.get("state")), "http": e.get("http", ""),
                "disclosed": disclosed,
                "days_since_disclosure": (ts - sent_ts).days if disclosed else None,
                "days_since_first_commit": (
                    int(base + (ts - gen).total_seconds() / 86400)
                    if gen and base is not None else None),
            })

    creds = {}
    for k, obs in series.items():
        first, confirm, flips = revocation([(o["ts"], o["state"]) for o in obs])
        latest = obs[-1]
        sent_ts = _sent_ts(ledger.get(k) or {})
        creds[k] = {
            "provider": k[0], "mask": k[1],
            "first_commit": ((info.get(k) or {}).get("first_location") or {}).get("date", "?")[:10],
            "disclosed": bool(sent_ts), "sent_at": sent_ts,
            "status": (ledger.get(k) or {}).get("status", "not logged"),
            "n_obs": len(obs), "n_alive": sum(1 for o in obs if o["state"] == "ALIVE"),
            "n_inconclusive": sum(1 for o in obs if o["state"] == "INCONCLUSIVE"),
            "first_obs": obs[0]["ts"], "last_obs": latest["ts"], "latest_state": latest["state"],
            "latest_days_since_first_commit": latest["days_since_first_commit"],
            "revoked_observed": first, "revoked_confirmed": confirm, "flips": flips,
            "time_to_revoke_days": (
                round((first - sent_ts).total_seconds() / 86400, 1)
                if (first and confirm and sent_ts) else None),
        }

    for ts in sorted({o["ts"] for obs in series.values() for o in obs}):
        row = {"ts": ts, "disclosed": 0, "alive": 0, "revoked": 0, "inconclusive": 0}
        for k, obs in series.items():
            o = next((x for x in obs if x["ts"] == ts), None)
            if not o or not o["disclosed"]:
                continue
            row["disclosed"] += 1
            confirm = creds[k]["revoked_confirmed"]
            if confirm and confirm <= ts:
                row["revoked"] += 1
            elif o["state"] == "ALIVE":
                row["alive"] += 1
            else:
                row["inconclusive"] += 1
        survival.append(row)

    return {"series": series, "creds": creds, "survival": survival, "dropped": dropped,
            "generated_at": datetime.now(timezone.utc)}


def report_lines(res: dict) -> list:
    creds, survival = res["creds"], res["survival"]
    dates = sorted({o["ts"] for obs in res["series"].values() for o in obs})
    by_mask = sorted(creds.values(), key=lambda c: (c["provider"], c["mask"]))
    live_now = [c for c in by_mask if c["latest_state"] == "ALIVE"]
    revoked = [c for c in by_mask if c["revoked_confirmed"]]
    disclosed = [c for c in by_mask if c["disclosed"]]
    exp = sorted(c["latest_days_since_first_commit"] for c in live_now
                 if c["latest_days_since_first_commit"] is not None)

    L = ["# Revocation tracking — verified-live credentials (masked)", "",
         f"_Generated {res['generated_at'].isoformat()} from alive-tracking.json, "
         f"disclosure/disclosure-log.json and combined.json by revocation_curve.py._", ""]
    L.append(f"{len(dates)} valid timepoints ({res['dropped']} dropped), "
             f"{_date(dates[0])} → {_date(dates[-1])}." if dates else "No valid timepoint yet.")

    L += ["", "## Status", "",
          "| provider | key (masked) | first commit | days since first commit | disclosure | latest state | "
          "revoked observed | confirmed | time to revoke (days) |", "|---|---|---|---|---|---|---|---|---|"]
    for c in by_mask:
        sent = f" ({c['sent_at']:%Y-%m-%d})" if c["sent_at"] else ""
        L.append(f"| {c['provider']} | `{c['mask']}` | {c['first_commit']} | "
                 f"{_or_q(c['latest_days_since_first_commit'])} | {c['status']}{sent} | "
                 f"{c['latest_state']} | {_date(c['revoked_observed'])} | {_yes(c['revoked_confirmed'])} | "
                 f"{_or_q(c['time_to_revoke_days'])} |")

    L += ["", "## Still-live evidence", ""]
    for c in live_now:
        L.append(f"- `{c['mask']}` ({c['provider']}): ALIVE at {c['n_alive']} of {c['n_obs']} observations, "
                 f"{_date(c['first_obs'])} → {_date(c['last_obs'])}, never observed REVOKED.")
    if not live_now:
        L.append("- No credential is currently observed live.")

    L += ["", "## Survival since disclosure", ""]
    if any(r["disclosed"] for r in survival):
        L += ["| date | disclosed | still live | revoked (confirmed) | inconclusive | % still live |",
              "|---|---|---|---|---|---|"]
        for r in survival:
            if r["disclosed"]:
                decided = r["alive"] + r["revoked"]
                pct = f"{100.0 * r['alive'] / decided:.0f}%" if decided else "—"
                L.append(f"| {_date(r['ts'])} | {r['disclosed']} | {r['alive']} | {r['revoked']} | "
                         f"{r['inconclusive']} | {pct} |")
    else:
        L.append("No disclosure has been logged yet (`disclosure/disclosure-log.json`), so no "
                 "time-to-revoke can be measured.")

    inconclusive = [(creds[k], o) for k, obs in sorted(res["series"].items()) for o in obs
                    if o["state"] == "INCONCLUSIVE"]
    flips = [c for c in by_mask if c["flips"]]
    L += ["", "## Review flags", "",
          f"- Dropped timepoints (no definitive answer at all): {res['dropped']}",
          f"- Inconclusive observations: {len(inconclusive)}"
          + (" — " + "; ".join(f"`{c['mask']}` {_date(o['ts'])} [{o['http']}]" for c, o in inconclusive[:12])
             if inconclusive else ""),
          f"- State flips (REVOKED, then ALIVE again): {len(flips)}"
          + (" — " + ", ".join(f"`{c['mask']}`" for c in flips) if flips else "")]

    L += ["", "## Report-ready summary", ""]
    if dates:
        L.append(f"On {_date(dates[-1])}, {len(live_now)} of {len(creds)} tracked credentials were re-verified "
                 f"live and {len(revoked)} were confirmed revoked"
                 + (f"; the live ones had been {exp[0]}–{exp[-1]} days since first commit "
                    f"(median {median(exp):.0f})." if exp else "."))
        if disclosed:
            ttr = sorted(c["time_to_revoke_days"] for c in disclosed if c["time_to_revoke_days"] is not None)
            still = [c for c in disclosed if c["latest_state"] == "ALIVE"]
            since = sorted((c["last_obs"] - c["sent_at"]).days for c in still)
            L.append(f"Of {len(disclosed)} disclosed credentials, {len(ttr)} "
                     f"{'was' if len(ttr) == 1 else 'were'} revoked a median of "
                     f"{median(ttr):.1f} days after disclosure" + (f" (range {ttr[0]}–{ttr[-1]} days); "
                                                                   if ttr else "; ")
                     + f"{len(still)} {'remains' if len(still) == 1 else 'remain'} live"
                     + (f" {since[0]}–{since[-1]} days after disclosure." if since else "."))
        else:
            L.append("No disclosure has been sent yet, so the exposure of every live credential is still growing.")
    return L


def write_csvs(res: dict, tdir: Path):
    tdir.mkdir(exist_ok=True)
    with open(tdir / "table8_tracking_series.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["provider", "key_masked", "observed", "state", "http", "disclosed",
                    "days_since_disclosure", "days_since_first_commit"])
        for k, obs in sorted(res["series"].items()):
            for o in obs:
                w.writerow([k[0], k[1], f"{o['ts']:%Y-%m-%dT%H:%M:%S%z}", o["state"], o["http"],
                            _yes(o["disclosed"]), _or_q(o["days_since_disclosure"]),
                            _or_q(o["days_since_first_commit"])])
    with open(tdir / "table9_survival_since_disclosure.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["date", "disclosed", "still_live", "revoked_confirmed", "inconclusive"])
        for r in res["survival"]:
            if r["disclosed"]:
                w.writerow([_date(r["ts"]), r["disclosed"], r["alive"], r["revoked"], r["inconclusive"]])


def selftest() -> int:
    masks = ("aaa…1111", "bbb…2222", "ccc…3333")

    def tp(day, states):
        return {"timestamp": f"2026-12-{day:02d}T08:17:00+00:00",
                "entries": [{"provider": "Prov", "mask": m, "state": s} for m, s in states.items()]}

    tps = [tp(10, {"aaa…1111": "ALIVE", "bbb…2222": "ALIVE", "ccc…3333": "ALIVE"}),
           tp(11, {"aaa…1111": "INCONCLUSIVE", "bbb…2222": "INCONCLUSIVE", "ccc…3333": "INCONCLUSIVE"}),
           tp(12, {"aaa…1111": "REVOKED", "bbb…2222": "REVOKED", "ccc…3333": "ALIVE"}),
           tp(13, {"aaa…1111": "REVOKED", "bbb…2222": "ALIVE", "ccc…3333": "ALIVE"}),
           tp(14, {"aaa…1111": "REVOKED", "bbb…2222": "ALIVE", "ccc…3333": "INCONCLUSIVE"})]
    ledger = {("Prov", "aaa…1111"): {"status": "sent", "sent_at": "2026-12-10T12:00:00+00:00"},
              ("Prov", "bbb…2222"): {"status": "sent", "sent_at": "2026-12-11T12:00:00+00:00"}}
    combined = {"generated_at": "2026-12-10T08:00:00+00:00",
                "alive": [{"provider": "Prov", "mask": m, "days_since_first_commit": 100,
                           "first_location": {"date": "2026-09-01T00:00:00+00:00"}} for m in masks]}
    res = analyze(tps, ledger, combined)
    c = res["creds"]
    a, b, d = c[("Prov", "aaa…1111")], c[("Prov", "bbb…2222")], c[("Prov", "ccc…3333")]
    last = {k: v for k, v in res["survival"][-1].items() if k != "ts"}
    checks = [
        ("offline timepoint dropped", res["dropped"] == 1),
        ("revocation confirmed on the second REVOKED observation", a["revoked_confirmed"] is not None),
        ("time to revoke measured from the disclosure",
         a["time_to_revoke_days"] == round((a["revoked_observed"] - a["sent_at"]).total_seconds() / 86400, 1)
         and a["time_to_revoke_days"] < 2),
        ("REVOKED then ALIVE again is a flip, not a revocation",
         b["flips"] == 1 and b["revoked_confirmed"] is None and b["latest_state"] == "ALIVE"),
        ("undisclosed credential never enters the survival table",
         not d["disclosed"] and d["n_alive"] == 3 and all(r["disclosed"] <= 2 for r in res["survival"])),
        ("inconclusive observation counted, not treated as revocation", d["n_inconclusive"] == 1),
        ("survival on the last date: 2 disclosed, 1 live, 1 revoked",
         last == {"disclosed": 2, "alive": 1, "revoked": 1, "inconclusive": 0}),
        ("exposure grows with the calendar", d["latest_days_since_first_commit"] == 104),
    ]
    ok = True
    for name, passed in checks:
        ok &= passed
        print(f"[selftest] {name:58s} {'OK' if passed else 'FAIL'}")
    with tempfile.TemporaryDirectory(prefix="lh-revocation-") as tmp:
        write_csvs(res, Path(tmp))
        names = sorted(p.name for p in Path(tmp).iterdir())
        rows = (Path(tmp) / "table8_tracking_series.csv").read_text(encoding="utf-8").count("\n") - 1
    files_ok = names == ["table8_tracking_series.csv", "table9_survival_since_disclosure.csv"] and rows == 12
    text = "\n".join(report_lines(res))
    text_ok = "Of 2 disclosed credentials, 1 was revoked a median of 1.8 days" in text
    ok &= files_ok and text_ok
    print(f"[selftest] {'CSV tables and report text':58s} {'OK' if files_ok and text_ok else 'FAIL'}")
    print("[selftest] " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default=str(Path(__file__).resolve().parent.parent / "leakhound-out"))
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()

    base = Path(args.base).resolve()
    series_path = base / "alive-tracking.json"
    tps = json.loads(series_path.read_text(encoding="utf-8")) if series_path.exists() else []
    ledger_path = base / "disclosure" / "disclosure-log.json"
    raw = json.loads(ledger_path.read_text(encoding="utf-8")).get("credentials", []) if ledger_path.exists() else []
    ledger = {(c.get("provider"), c.get("mask")): c for c in raw}
    combined = json.loads((base / "combined.json").read_text(encoding="utf-8"))
    res = analyze(tps, ledger, combined)
    (base / "REVOCATION-CURVE.md").write_text("\n".join(report_lines(res)) + "\n", encoding="utf-8")
    write_csvs(res, base / "tables")
    live = sum(1 for c in res["creds"].values() if c["latest_state"] == "ALIVE")
    print(f"[revocation] timepoints={len(res['survival'])} dropped={res['dropped']} credentials={len(res['creds'])} "
          f"live_now={live} revoked_confirmed={sum(1 for c in res['creds'].values() if c['revoked_confirmed'])} "
          f"disclosed={sum(1 for c in res['creds'].values() if c['disclosed'])}")
    print(f"[revocation] wrote {base / 'REVOCATION-CURVE.md'} + tables/table8_tracking_series.csv, table9_survival_since_disclosure.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
