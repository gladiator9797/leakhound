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
4. Verdicts: `ALIVE` (reportable) / `DEAD` (provider rejected — rotation only, not reportable) /
   `UNVERIFIED` (rate-limit, network, non-validating endpoint, or no read-only check exists — no claim).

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

Detection-only (no safe read-only check): Perplexity, Zhipu/GLM, AWS (sigv4 STS is on the
roadmap), PyPI, JWT/private keys/filename rules. These are never claimed alive.

## Rules

`--list-rules` prints the full table. Format rules are compiled into a single alternation pass
(fast on big blobs); context rules are keyword-gated; an entropy sweep catches generic
`password/secret/token` assignments. A placeholder denylist (`${VAR}`, `xxxx`, `<your-key>`,
`example`, `changeme`, …) downgrades template/demo values to low-confidence and skips verification.

## Responsible use

Use only against repositories you are authorized to audit (your org, an engagement's scope, or a
bug-bounty program that covers it). If you find someone's live key: report it to the owner/program
for revocation — **never use it**, even read-only beyond the whoami check. Dead keys are not
findings; say so explicitly. UNVERIFIED is not ALIVE — no claims without the control contrast.


## Research results (2026-12 snapshot)

This repository doubles as the tooling for a multi-surface secret-sprawl measurement study
(read-only methodology; ~1,300 repository-equivalent targets across 12 collection lanes):

- **3,744 distinct credentials** extracted and quality-classified (format/context/entropy,
  placeholder-denylisted); **748 verified dead** via provider APIs with mutated bogus-value
  controls.
- **9 verified-live credentials** — 0% live rate for GitHub partner-program providers
  (OpenAI/Anthropic/Google, n=563 exposures) vs **2.6–3.5%** for non-partner providers
  (DeepSeek, Qwen, GLM, Kimi, Mistral, Telegram bots), median public exposure
  **429 days** before detection.
- Unbiased baseline (recently created repos, no keyword bias): **~4% of repos** contain at
  least one format-valid LLM key candidate.
- Full methodology, limitations, and reproducibility notes are generated by
  `final_report.py`; per-wave seeds and pools make every number reproducible.

Findings are disclosed to providers/owners for revocation; credentials are never used
beyond read-only verification.

## CI/CD integration

Every run writes `leakhound.sarif` (SARIF 2.1.0) — drop-in for GitHub code scanning.

**Use as a GitHub Action** (any repo):

```yaml
- uses: gladiator9797/leakhound@v1.1.1
  with:
    verify: 'true'        # read-only liveness check + bogus-value control
    upload-sarif: 'true'
```

The action scans the checked-out repo with full history, fails the job only on
verified-live credentials, uploads `leakhound.sarif` to code scanning, and attaches
the full report as a workflow artifact. This repo dogfoods itself via
`.github/workflows/self-scan.yml` (push/PR/weekly cron).

Exit codes: `1` = verified-ALIVE findings present (fail the build), `0` = clean,
`2` = error. With `--no-verify`, findings are reported but never fail the build.

## Upstream contributions

`contrib/gitleaks-rules.toml` holds proposed rules for [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks)
covering LLM providers under-covered upstream (OpenRouter incl. provisioned keys,
Zhipu/GLM, Moonshot/Kimi, DashScope/Qwen, DeepSeek, Together, Cerebras, Fireworks,
xAI, Perplexity, Tencent Cloud, Anyscale). Rule set is measure-backed: our study
measured a 0.0% live rate for GitHub partner-program providers vs 3.47% for
non-partner providers — the gap these rules close. Same rules are candidates for
[semgrep-rules](https://github.com/semgrep/semgrep-rules) (Secrets ruleset) and
[nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (credential
detection templates) — open PRs against those repos to contribute upstream.

## Research sweeps (`sweep.py`)

For authorized prevalence studies of public-code secret sprawl
(NDSS'19 "How Bad Can It Git?" methodology adapted to LLM keys):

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
