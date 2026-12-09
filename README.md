# leakhound

[![self-scan](https://github.com/gladiator9797/leakhound/actions/workflows/self-scan.yml/badge.svg)](https://github.com/gladiator9797/leakhound/actions/workflows/self-scan.yml)

Git repo secret-leak scanner with a **primary focus on LLM/AI provider API keys** (OpenRouter,
OpenAI, Anthropic, Gemini, Groq, xAI, DeepSeek, Mistral, Cerebras, Fireworks, Together, Cohere,
Hugging Face, Replicate, Perplexity, Moonshot, DashScope/Qwen, Zhipu/GLM …), plus ~50 classic
provider rules (AWS, GitHub, GitLab, Slack, Stripe, SendGrid, …), filename/keystore rules and an
entropy sweep.

**Input**: a repository link — GitHub / GitLab / Bitbucket / any https git remote, or a local path.
**Output**: `findings.json` (full values) + `report.md` — with **liveness verdicts**. Only
`ALIVE` (verified live) findings are reportable; `DEAD` keys are rotation-only notes.

## Usage

```bash
# scan any repo link (full history, all branches + tags), verify keys live
python3 -I leakhound.py https://github.com/<owner>/<repo>

# GitLab / Bitbucket links work the same
python3 -I leakhound.py https://gitlab.com/<group>/<project>
python3 -I leakhound.py https://bitbucket.org/<workspace>/<slug>

# useful flags
--llm-only            # report only LLM-tier findings
--no-verify           # skip live verification (detection only)
--redact              # mask values even in findings.json
--include-prs         # also fetch GitHub PR head refs (refs/pull/*)
--max-total-mb 256    # soft byte budget (default 256 MB of blob content)
--timeout 1800        # wall-clock cap
--keep                # keep the bare clone for inspection
--list-rules          # show all rules + which have live verification
--selftest            # synthetic repo with planted keys incl. deleted-file history
```

Exit codes: `1` = at least one ALIVE finding, `0` = clean/nothing alive, `2` = error.

## Liveness verification (the core discipline)

A hit is only **reportable if proven live**. Verification is strictly:

1. **Read-only whoami-style endpoints only** — e.g. OpenRouter `GET /api/v1/key`, OpenAI
   `GET /v1/models`, Anthropic `GET /v1/models`, Gemini `GET /v1beta/models`, HF
   `GET /api/whoami-v2`, Replicate `GET /v1/account`, Slack `auth.test`, Stripe `GET /v1/balance` …
   **No completions/inference calls** — those cost the victim money and would be unauthorized use.
2. **Mutated bogus-value control** — every positive is calibrated: the same endpoint must reject a
   mutated copy of the key. Only the contrast (real accepted + mutated rejected) proves `ALIVE`.
   Endpoints that accept the bogus key are flagged `UNVERIFIED` (no auth validation), never `ALIVE`.
3. **Body-level error contracts** — providers like Slack answer `HTTP 200 {"ok":false}`; these are
   treated as negative. Gemini's `400 INVALID_ARGUMENT` on bad keys is classified as `DEAD`.
4. Verdicts: `ALIVE` / `ALIVE_WITH_BALANCE` / `ALIVE_ZERO_BALANCE` (reportable; the last two only
   where a read-only balance endpoint exists) / `DEAD` (provider rejected — rotation only, not
   reportable) / `UNVERIFIED` (rate-limit, network, non-validating endpoint — no claim) /
   `NOT_CHECKED` (no safe read-only check, or a low-confidence match never submitted).

## Safety model (scanned repos are hostile data — trojans/backdoors expected)

* Repos are cloned **bare** — no working tree is ever materialized, so no postinstall hooks, build
  scripts, or "looks-like-source" trojan can ever execute.
* git is hardened per run: `core.hooksPath` → empty dir, `fsmonitor=false`, `fsckObjects=true`,
  system/global git config nulled (`GIT_CONFIG_NOSYSTEM`, `GIT_CONFIG_GLOBAL=/dev/null`),
  credential prompts disabled (`GIT_TERMINAL_PROMPT=0`, askpass stub, ssh BatchMode).
* Blob contents are **only regex-scanned in memory** — never executed, never imported, never
  extracted to disk (zip/jar/apk/ipa members are read in-memory with bomb caps: 50 MB/archive,
  5 MB/entry, 300 entries, 100 MB total).
* Run with `python3 -I` (isolated mode), **stdlib only — zero third-party dependencies**.
* Hard caps: blob size (5 MB), total bytes, commit count, finding count, wall-clock timeout.

## Verified-check coverage

| Tier | Providers with live read-only check |
|---|---|
| LLM | OpenRouter, OpenAI, Anthropic, Gemini, Groq, xAI, Cerebras, Fireworks, Mistral, DeepSeek, Together, Cohere, Moonshot/Kimi, DashScope/Qwen, Zhipu/GLM, StepFun, SiliconFlow, 01.AI, Hugging Face, Replicate |
| Classic | GitHub (PAT/fine-grained/OAuth), GitLab PAT, Slack (token + webhook), Stripe live, SendGrid, Mailgun, Telegram bots, npm, Discord webhook |

Detection-only (no safe read-only check): AI21, Anyscale, Azure OpenAI, Baichuan, Doubao/Ark,
LiteLLM, MiniMax, Novita, Perplexity, Qianfan, Supabase service, Tencent Cloud, Weights &
Biases, xFYun/Spark, generic `sk-…`, and most classic providers (Databricks, DigitalOcean,
Figma, Linear, Notion, Sentry, Shopify, Twilio, …). AWS access keys are verified through STS
`GetCallerIdentity` (SigV4) when a secret key sits in the same file. Everything else is never
claimed alive.

## Rules

`--list-rules` prints the full table. Format rules are compiled into a single alternation pass
(fast on big blobs); context rules are keyword-gated; an entropy sweep catches generic
`password/secret/token` assignments. A placeholder denylist (`${VAR}`, `xxxx`, `<your-key>`,
`example`, `changeme`, …) downgrades template/demo values to low-confidence and skips verification.

**Suppression.** A line ending in `# leakhound:ignore` is skipped (like `gitleaks:allow`). For
fixtures a repository cannot scrub out of its own history, a `.leakhoundignore` file at the
repository HEAD lists one entry per line — `path`, `rule:path`, `rule:path:line`, or a directory
(`tests/fixtures/`) — and applies to every commit. This repository ships one for the synthetic
selftest fixtures its early commits planted.

## Responsible use

Use only against repositories you are authorized to audit (your org, an engagement's scope, or a
bug-bounty program that covers it). If you find someone's live key: report it to the owner/program
for revocation — **never use it**, even read-only beyond the whoami check. Dead keys are not
findings; say so explicitly. UNVERIFIED is not ALIVE — no claims without the control contrast.


## Research results (2026-12 snapshot)

This repository is the tooling for a multi-surface secret-sprawl measurement
(read-only methodology; 2,544 lane-target scans covering 1,237 repositories across
10 collection lanes, aggregated by `combine.py` and rendered by `final_report.py`):

- **1,041 distinct LLM-provider key candidates** at FORMAT/CONTEXT confidence
  (plus 2,834 low-confidence look-alikes that are listed but never submitted for
  verification); **791 verified** through provider APIs with mutated bogus-value
  controls.
- **786 verified dead, 5 verified live.** Keys of GitHub secret-scanning
  partner providers had a **0% live rate (0/721, 95% CI 0–0.53%)**; non-partner
  providers **7.1% (5/70, 95% CI 3.1–15.7%)**, Fisher exact p = 4.7e-06. The gap
  holds at repository level and after removing keys found only in
  test/fixture/doc paths. 4 Telegram bot tokens were live as well; median time
  since first commit of the live credentials: 419 days.
- Unbiased frame (619 most recently created repositories): 6.3% hold at least one
  LLM key candidate (95% CI 4.6–8.5%), none a verified-live one.
- Full methodology, limitations, and reproducibility notes are generated by
  `final_report.py`; per-wave seeds and pools make every number reproducible.

Disclosure to the owners and providers of live credentials is prepared (not yet
sent); credentials were never used beyond the read-only verification. Findings
datasets are not published.

## CI/CD integration

Every run writes `leakhound.sarif` (SARIF 2.1.0) — drop-in for GitHub code scanning.

**Use as a GitHub Action** (any repo):

```yaml
- uses: gladiator9797/leakhound@v1.2.1
  with:
    verify: 'true'        # read-only liveness check + bogus-value control
    upload-sarif: 'true'
```

The action scans the checked-out repo with full history, fails the job only on
verified-live credentials, uploads `leakhound.sarif` to code scanning, and attaches
the full report as a workflow artifact. This repo dogfoods itself via
`.github/workflows/self-scan.yml` (push, pull request and a daily cron).

Exit codes: `1` = verified-ALIVE findings present (fail the build), `0` = clean,
`2` = error. With `--no-verify`, findings are reported but never fail the build.

## Upstream contributions

`contrib/gitleaks-rules.toml` holds 11 proposed rules for [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks)
for key formats its default config does not detect (checked against `config/gitleaks.toml`
on 2026-12-09): OpenRouter incl. provisioned keys, Zhipu/GLM, Moonshot/Kimi, DashScope/Qwen,
DeepSeek, Together, Cerebras, Fireworks, xAI, Tencent Cloud, Anyscale. DashScope/Qwen,
Zhipu/GLM, Moonshot/Kimi and DeepSeek account for 4 of the 5 verified-live leaked keys in
the measurement above — formats where nothing revokes a leaked key automatically. No PR has
been submitted yet. The same shapes are prepared for
[semgrep-rules](https://github.com/semgrep/semgrep-rules) (`contrib/semgrep-llm-keys.yaml`, 11
rules) and [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
(`contrib/nuclei-llm-provider-keys.yaml`, 10 shapes — OpenRouter already has a file template
there). `python3 -I contrib/testdata/check_rules.py` runs all three against a synthetic fixture
that is generated at run time.

## Research sweeps (`sweep.py`)

For authorized prevalence studies of public-code secret sprawl
(NDSS 2020 "How Bad Can It Git?" methodology adapted to LLM keys):

```bash
python3 -I sweep.py --out ../leakhound-out/wave1 --sample 120 --workers 4
```

Pipeline: GitHub code search (LLM key literals + `*.env` env-var names, paginated, rate-limit
polite) → filter forks/archived/oversized → random-seeded reproducible sample → leakhound scans
(full history, bounded concurrency) → aggregate prevalence per provider with masked SUMMARY.md.
Full values live only in the local `findings.json` dataset — treat as restricted research data:
never publish, commit, or use credentials; disclose ALIVE findings to the provider's security
contact for revocation. Every wave is reproducible via `--seed`; `queries.json` / `pool.json` /
`scans.json` record the methodology trail.

## Study tooling (offline, masks only)

| script | role |
|---|---|
| `combine.py` | merges every lane into `combined.json` + CSV tables: official partner classification, confidence classes, Wilson CIs, Fisher exact tests, sensitivity analyses |
| `final_report.py` | renders the report from `combined.json` — nothing hand-copied |
| `track_alive.py` | one timepoint per run for every credential ever seen live: `ALIVE` / `REVOKED` / `INCONCLUSIVE` (`--selftest` runs offline) |
| `revocation_curve.py` | timepoints + a disclosure ledger → still-live evidence trail, survival since disclosure, time-to-revoke |
| `attribute_backfill.py` | restores first-seen dates for datasets scanned before v1.2.0 |

A key is `REVOKED` only when the endpoint still rejects the mutated control and answers the key
with 401; outages, rate limits, 404 and 403 are `INCONCLUSIVE`, so an outage is never recorded
as a revocation.
