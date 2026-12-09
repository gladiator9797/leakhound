#!/usr/bin/env python3
"""
leakhound — git repo secret-leak scanner with a focus on LLM/AI provider API keys.

Input : a repository link (GitHub / GitLab / Bitbucket / any https git remote) or a local path.
Output: findings.json (full values) + report.md (ALIVE keys verified live, dead keys marked dead).

Safety model (scanned repos are treated as HOSTILE data — never executed):
  * repos are cloned BARE (no working tree is ever materialized) with hooks disabled,
    fsmonitor disabled, system/global git config nulled, fsck enabled, prompts disabled;
  * blob contents are only regex-scanned in memory — never executed, never imported,
    never written outside the work dir, no interpreter/build tool ever runs inside them;
  * stdlib only (zero third-party deps) — run with `python3 -I`;
  * hard caps: blob size, total bytes, object count, wall-clock timeout.

Verification ("must be alive to be reported"):
  * provider whoami-style READ-ONLY endpoints only — NO completions/inference calls
    (those cost the victim money and would be unauthorized use);
  * every positive verdict is calibrated with a mutated bogus-value control: only the
    contrast (real key accepted, mutated key rejected) proves the value is genuine;
  * endpoints that accept a bogus key are flagged as non-validating (public/unauthenticated)
    and the finding is NOT claimed as alive.

Use only against repositories you are authorized to audit. Report leaks responsibly.
"""

from __future__ import annotations

import argparse
import base64
import bisect
import hashlib
import hmac
import io
import json
import math
import os
import random
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timezone

TOOL_VERSION = "1.2.1"
UA = f"leakhound/{TOOL_VERSION} (authorized security research; read-only)"

SEV_ORDER = {"CRIT": 4, "HIGH": 3, "MED": 2, "LOW": 1}
CONF_ORDER = {"FORMAT": 3, "CONTEXT": 2, "ENTROPY": 1, "LOW": 0}

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def R(id_, provider, sev, conf, rx, kw=None, kw_any=None, tier="classic", verify=None, hex_fp=False):
    """kw: ALL keywords must appear in the line (lowercased). kw_any: at least one.
    hex_fp: pure-hex captures + broad kw = hash/md5 FP signature -> confidence downgraded LOW."""
    return {
        "id": id_, "provider": provider, "sev": sev, "conf": conf,
        "rx": rx, "kw": kw or [], "kw_any": kw_any or [],
        "tier": tier, "verify": verify, "hex_fp": hex_fp,
    }

# ---- LLM / AI model provider keys (primary focus) ----
LLM_RULES = [
    R("openrouter",      "OpenRouter",       "CRIT", "FORMAT", r"\bsk-or-(?:v1|vk1)-[0-9a-f]{64}\b", tier="llm", verify="openrouter"),
    R("openai_marked",   "OpenAI",           "CRIT", "FORMAT", r"\bsk-[A-Za-z0-9_\-]{10,}T3BlbkFJ[A-Za-z0-9_\-]{10,}", tier="llm", verify="openai"),
    R("openai_proj",     "OpenAI",           "CRIT", "FORMAT", r"\bsk-proj-[A-Za-z0-9_\-]{40,}", tier="llm", verify="openai"),
    R("anthropic",       "Anthropic",        "CRIT", "FORMAT", r"\bsk-ant-[A-Za-z0-9_\-]{20,}", tier="llm", verify="anthropic"),
    R("google_gemini",   "Google (Gemini)",  "HIGH", "FORMAT", r"\bAIza[0-9A-Za-z_\-]{35}\b", tier="llm", verify="google_gemini"),
    R("groq",            "Groq",             "CRIT", "FORMAT", r"\bgsk_[A-Za-z0-9]{20,60}\b", tier="llm", verify="groq"),
    R("xai",             "xAI (Grok)",       "HIGH", "FORMAT", r"\bxai-[A-Za-z0-9]{10,}\b", tier="llm", verify="xai"),
    R("cerebras",        "Cerebras",         "HIGH", "FORMAT", r"\bcsk-[a-z0-9]{40,60}\b", tier="llm", verify="cerebras"),
    R("fireworks",       "Fireworks AI",     "HIGH", "FORMAT", r"\bfw_[A-Za-z0-9]{16,64}\b", tier="llm", verify="fireworks"),
    R("mistral_api",     "Mistral AI",       "HIGH", "CONTEXT", r"\b([A-Za-z0-9]{32})\b", kw=["mistral"], tier="llm", verify="mistral", hex_fp=True),
    R("deepseek",        "DeepSeek",         "HIGH", "CONTEXT", r"\b(sk-[a-f0-9]{32})\b", kw=["deepseek"], tier="llm", verify="deepseek"),
    R("together",        "Together AI",      "HIGH", "CONTEXT",
      r"(?i:\bTOGETHER[_\-]?API[_\-]?KEY[\"'\s:=]{1,6}([0-9a-f]{64})\b)", tier="llm", verify="together"),
    R("cohere",          "Cohere",           "MED",  "CONTEXT", r"\b([A-Za-z0-9]{40})\b", kw=["cohere"], tier="llm", verify="cohere", hex_fp=True),
    R("huggingface",     "Hugging Face",     "HIGH", "FORMAT", r"\bhf_[A-Za-z0-9]{30,44}\b", tier="llm", verify="huggingface"),
    R("replicate",       "Replicate",        "HIGH", "FORMAT", r"\br8_[A-Za-z0-9]{30,44}\b", tier="llm", verify="replicate"),
    R("perplexity",      "Perplexity",       "HIGH", "FORMAT", r"\bpplx-[A-Za-z0-9]{30,60}\b", tier="llm"),
    R("moonshot",        "Moonshot (Kimi)",  "HIGH", "CONTEXT", r"\b(sk-[A-Za-z0-9]{28,48})\b", kw_any=["moonshot", "kimi"], tier="llm", verify="moonshot"),
    R("dashscope",       "Alibaba DashScope/Qwen", "HIGH", "CONTEXT", r"\b(sk-[a-zA-Z0-9]{32})\b", kw_any=["dashscope", "qwen"], tier="llm", verify="dashscope"),
    R("zhipu",           "Zhipu (GLM)",      "HIGH", "CONTEXT", r"\b([0-9a-f]{32}\.[A-Za-z0-9]{16})\b", kw_any=["zhipu", "glm", "bigmodel", "chatglm"], tier="llm", verify="zhipu"),
    R("stepfun",         "StepFun",          "HIGH", "CONTEXT", r"\b(sk-[A-Za-z0-9]{30,60})\b", kw_any=["stepfun", "step_api_key"], tier="llm", verify="stepfun"),
    R("siliconflow",     "SiliconFlow",      "HIGH", "CONTEXT", r"\b(sk-[A-Za-z0-9]{20,60})\b", kw_any=["siliconflow"], tier="llm", verify="siliconflow"),
    R("lingyi_yi",       "01.AI (Yi)",       "HIGH", "CONTEXT", r"\b(sk-[A-Za-z0-9]{30,60})\b", kw_any=["lingyiwanwu", "lingyi", "01.ai"], tier="llm", verify="lingyi"),
    R("minimax_jwt",     "MiniMax",          "MED",  "CONTEXT", r"\b(eyJ[A-Za-z0-9_\-]{20,}\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,})\b", kw_any=["minimax", "group_id"], tier="llm"),
    R("qianfan",         "Baidu Qianfan",    "MED",  "CONTEXT", r"\b(bce-v3/ALTAK-[A-Za-z0-9]{15,40}/[A-Za-z0-9+/=]{20,80})\b", kw_any=["qianfan", "baidu", "ernie", "bce"], tier="llm"),
    R("doubao_ark",      "Volcengine Doubao","MED",  "CONTEXT", r"\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b", kw_any=["doubao", "volcengine", "ark_api"], tier="llm"),
    R("tencent_secret",  "Tencent Cloud",    "HIGH", "FORMAT", r"\bAKID[A-Za-z0-9]{13,40}\b", tier="llm"),
    R("ai21",            "AI21 Labs",        "MED",  "CONTEXT", r"(?i:\bAI21[_\-]?API[_\-]?KEY[\"'\s:=]{1,6}([A-Za-z0-9]{32})\b)", tier="llm"),
    R("supabase_service", "Supabase service_role", "CRIT", "CONTEXT",
      r"\b(eyJ[A-Za-z0-9_\-]{20,}\.eyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,})\b",
      kw_any=["supabase", "service_role", "anon_key"], tier="llm"),
    R("anyscale",        "Anyscale",         "HIGH", "FORMAT", r"\besecret_[A-Za-z0-9_\-]{16,}\b", tier="llm"),
    R("azure_openai",    "Azure OpenAI",     "HIGH", "CONTEXT", r"\b([a-f0-9]{32})\b",
      kw_any=["azureopenai", "azure_openai", "openai_azure", "aoai"], tier="llm"),
    R("novita",          "Novita AI",        "HIGH", "CONTEXT", r"\b(sk_[A-Za-z0-9]{20,60})\b", kw_any=["novita"], tier="llm"),
    R("xfyun_spark",     "iFlytek Spark",    "MED",  "CONTEXT", r"\b([a-fA-F0-9]{32})\b",
      kw_any=["xfyun", "iflytek", "spark_api"], tier="llm"),
    R("baichuan",        "Baichuan",         "MED",  "CONTEXT", r"\b([A-Za-z0-9]{32})\b", kw_any=["baichuan"], tier="llm"),
    R("wandb",           "Weights & Biases", "MED",  "CONTEXT", r"\b([a-f0-9]{40})\b", kw_any=["wandb"], tier="llm"),
    R("litellm_vkey",    "LiteLLM virtual",  "MED",  "CONTEXT", r"\b(sk-[A-Za-z0-9]{20,60})\b", kw_any=["litellm", "llm_router"], tier="llm"),
    R("generic_llm_sk",  "Unknown LLM-compatible", "MED", "CONTEXT", r"\b(sk-[A-Za-z0-9]{30,60})\b",
      kw_any=["llm", "model", "chat", "completions", "inference", "aiproxy", "oneapi", "new-api"], tier="llm"),
]

# ---- classic providers (secondary, still scanned for completeness) ----
CLASSIC_RULES = [
    R("aws_access_key_id", "AWS",        "CRIT", "FORMAT", r"\b(?:AKIA|ASIA|ABIA|ACCA|ANPA)[A-Z0-9]{16}\b"),
    R("aws_secret_key",    "AWS",        "CRIT", "CONTEXT",
      r"aws.{0,40}?(?:secret[_-]?access[_-]?key|access[_-]?key[_-]?secret|secret[_-]?key)\s*[:=]\s*[\x22\x27]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
      kw=["aws"]),
    R("aws_mws",           "AWS MWS",    "HIGH", "FORMAT", r"\bamzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"),
    R("aws_appsync",       "AWS AppSync","HIGH", "FORMAT", r"\bda2-[0-9a-z]{26}\b"),
    R("aliyun_ak",         "Aliyun",     "HIGH", "FORMAT", r"\bLTAI[A-Za-z0-9]{12,28}\b"),
    R("github_pat_classic","GitHub",     "CRIT", "FORMAT", r"\bghp_[0-9A-Za-z]{36}\b", verify="github"),
    R("github_pat_fine",   "GitHub",     "CRIT", "FORMAT", r"\bgithub_pat_[0-9A-Za-z_]{60,90}\b", verify="github"),
    R("github_app_token",  "GitHub",     "HIGH", "FORMAT", r"\bgh[osr]_[0-9A-Za-z]{36}\b", verify="github"),
    R("gitlab_pat",        "GitLab",     "CRIT", "FORMAT", r"\bglpat-[0-9A-Za-z_\-]{20,40}\b", verify="gitlab"),
    R("slack_token",       "Slack",      "HIGH", "FORMAT", r"\bxox[baprsae]-[0-9A-Za-z\-]{10,250}\b", verify="slack"),
    R("slack_webhook",     "Slack",      "HIGH", "FORMAT",
      r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]{5,15}/B[A-Za-z0-9_]{5,15}/[A-Za-z0-9]{18,32}", verify="slack_webhook"),
    R("stripe_live",       "Stripe",     "CRIT", "FORMAT", r"\b[sr]k_live_[0-9A-Za-z]{20,80}\b", verify="stripe"),
    R("stripe_test",       "Stripe",     "LOW",  "FORMAT", r"\b[sr]k_test_[0-9A-Za-z]{20,80}\b"),
    R("twilio_api_key",    "Twilio",     "HIGH", "CONTEXT", r"\b(SK[0-9a-f]{32})\b", kw=["twilio"]),
    R("twilio_sid",        "Twilio",     "LOW",  "CONTEXT", r"\b(AC[a-f0-9]{32})\b", kw=["twilio"]),
    R("sendgrid",          "SendGrid",   "HIGH", "FORMAT", r"\bSG\.[A-Za-z0-9_\-]{16,40}\.[A-Za-z0-9_\-]{16,70}\b", verify="sendgrid"),
    R("mailgun_key",       "Mailgun",    "HIGH", "CONTEXT", r"\b(key-[0-9a-zA-Z]{32})\b", kw=["mailgun"], verify="mailgun"),
    R("gcp_oauth_secret",  "Google OAuth","HIGH","FORMAT", r"\bGOCSPX-[A-Za-z0-9_\-]{28,64}\b"),
    R("firebase_server_key","Firebase",  "HIGH", "FORMAT", r"\bAAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}\b"),
    R("azure_storage_key", "Azure",      "HIGH", "FORMAT", r"(?i:AccountKey=[A-Za-z0-9+/=]{60,120})"),
    R("discord_webhook",   "Discord",    "HIGH", "FORMAT",
      r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/[0-9]{10,25}/[A-Za-z0-9_\-]{30,}", verify="discord_webhook"),
    R("discord_bot",       "Discord",    "HIGH", "FORMAT", r"\b[MN][A-Za-z0-9]{23}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,40}\b"),
    R("telegram_bot",      "Telegram",   "HIGH", "FORMAT", r"\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}\b", verify="telegram"),
    R("npm_token",         "npm",        "HIGH", "FORMAT", r"\bnpm_[A-Za-z0-9]{36}\b", verify="npm"),
    R("pypi_token",        "PyPI",       "HIGH", "FORMAT", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,250}\b"),
    R("jwt",               "JWT",        "MED",  "FORMAT", r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    R("private_key",       "PEM",        "CRIT", "FORMAT", r"-----BEGIN (?:[A-Z0-9]{1,10} )?PRIVATE KEY(?: BLOCK)?-----"),
    R("ansible_vault",     "Ansible",    "HIGH", "FORMAT", r"\$ANSIBLE_VAULT;[0-9.]{1,8};[A-Za-z0-9]{1,64}"),
    R("htpasswd_line",     "htpasswd",   "MED",  "FORMAT",
      r"\b[A-Za-z0-9._@\-]{2,64}:\$(?:apr1|2[aby]|1|[56])\$[./A-Za-z0-9]{20,99}"),
    R("db_uri_creds",      "DB URI",     "HIGH", "FORMAT",
      r"(?i:\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sftp|ftp|snowflake|trino)://[^\s:@/\x22\x27`]{1,64}:[^\s@/\x22\x27`]{3,128}@[^\s\x22\x27`]{2,200})"),
    R("url_basic_auth",    "URL creds",  "LOW",  "FORMAT",
      r"(?i:\bhttps?://[^\s:@/\x22\x27`]{1,64}:[^\s@/\x22\x27`]{3,128}@[^\s\x22\x27`]{2,200})"),
    R("shopify_token",     "Shopify",    "HIGH", "FORMAT", r"\bshp(?:at|ca|pa|ss)_[a-f0-9]{32}\b"),
    R("square_token",      "Square",     "HIGH", "FORMAT", r"\bsq0(?:atp|csp)-[A-Za-z0-9_\-]{22,60}\b"),
    R("braintree",         "Braintree",  "HIGH", "FORMAT", r"\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b"),
    R("vault_token",       "HashiCorp Vault","HIGH","FORMAT", r"\bhvs\.[A-Za-z0-9_\-]{20,90}\b"),
    R("grafana_sa",        "Grafana",    "HIGH", "FORMAT", r"\bglsa_[A-Za-z0-9]{32}\b"),
    R("databricks",        "Databricks", "HIGH", "FORMAT", r"\bdapi[0-9a-fA-F]{32}\b"),
    R("digitalocean",      "DigitalOcean","HIGH","FORMAT", r"\bdop_v1_[a-f0-9]{64}\b"),
    R("newrelic",          "New Relic",  "HIGH", "FORMAT", r"\bNRAK-[A-Z0-9]{27}\b"),
    R("sentry_token",      "Sentry",     "HIGH", "FORMAT", r"\bsntrys_[A-Za-z0-9+/=_\-]{40,200}\b"),
    R("notion_token",      "Notion",     "HIGH", "FORMAT", r"\b(?:secret_|ntn_)[A-Za-z0-9]{40,50}\b"),
    R("linear_api",        "Linear",     "HIGH", "FORMAT", r"\blin_api_[A-Za-z0-9]{40}\b"),
    R("figma_token",       "Figma",      "MED",  "FORMAT", r"\bfigd_[A-Za-z0-9_\-]{27,44}\b"),
    R("postman_key",       "Postman",    "HIGH", "FORMAT", r"\bPMAK-[A-Za-z0-9_\-]{50,90}\b"),
    R("cloudflare_token",  "Cloudflare", "MED",  "CONTEXT", r"\b([A-Za-z0-9_\-]{40})\b", kw=["cloudflare"], hex_fp=True),
    R("datadog_key",       "Datadog",    "MED",  "CONTEXT", r"\b([0-9a-f]{32})\b", kw=["datadog"], hex_fp=True),
    R("facebook_token",    "Meta",       "MED",  "CONTEXT", r"\b(EA[A-Za-z0-9]{80,})\b", kw_any=["facebook", "meta_", "fb_"]),
    R("gcp_sa_json",       "GCP SA JSON","HIGH", "FORMAT", r"\x22type\x22\s*:\s*\x22service_account\x22"),
    R("sa_json_privkey",   "GCP SA JSON","CRIT", "FORMAT", r"\x22private_key\x22\s*:\s*\x22-----BEGIN"),
    R("generic_env_secret","Env secret", "MED",  "CONTEXT",
      r"(?i:^[ \t]*(?:export[ \t]+)?[A-Za-z0-9_]*(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|ACCESS_?KEY|AUTH_?TOKEN|PRIVATE_?KEY)[A-Za-z0-9_]*[ \t]*[:=][ \t]*[\x22\x27]?([^\s\x22\x27`]{8,200}))"),
    R("basic_auth_header", "Auth header","MED",  "CONTEXT",
      r"(?i:(?:authorization|auth)[\x22\x27\s:=]{1,6}(?:basic|bearer)\s+[A-Za-z0-9+/\-_=.]{16,})",
      kw_any=["authorization", "bearer", "basic"]),
]

RULES = LLM_RULES + CLASSIC_RULES

# Placeholder denylist (vault skill: `${VAR}`, xxx, <...>, your…, example, changeme …)
ALLOWLIST_RX = re.compile(
    r"\$\{[^}]{0,80}\}"                       # ${VAR} template
    r"|x{4,}"                                  # xxxx
    r"|<[a-z0-9_ \-]{2,40}>"                   # <your-key>
    r"|\b(example|sample|placeholder|changeme|dummy|redacted|not_?a?_?real|insert[_-])\b"
    r"|\byour[-_](api|key|token|secret|openai|anthropic)\b"
    r"|0{12,}",
    re.IGNORECASE,
)

ENTROPY_KW = ("password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
              "api-key", "auth", "credential", "private_key", "access_key",
              "signing", "bearer", "authorization")
ENTROPY_TOKEN_RX = re.compile(r"[A-Za-z0-9+/\-_=.]{20,200}")  # leakhound:ignore (regex source, not a secret)

FILE_RULES = [
    (r"(^|/)\.env(\.[^/]*)?$",                            "HIGH", r"="),
    (r"(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)(\..*)?$", "CRIT", r"PRIVATE KEY"),
    (r"\.pem$",                                           "HIGH", r"PRIVATE KEY|CERTIFICATE"),
    (r"\.ppk$",                                           "HIGH", r"PuTTY-User-Key"),
    (r"\.(pfx|p12|jks|keystore|kdbx)$",                   "MED",  None),
    (r"(^|/)(credentials|client_secret[^/]*|service[-_]?account[^/]*)\.json$", "HIGH", None),
    (r"(^|/)\.netrc$",                                    "HIGH", r"password"),
    (r"(^|/)htpasswd$",                                   "MED",  r"\$"),
    (r"(^|/)\.git-credentials$",                          "CRIT", r"://"),
    (r"(^|/)\.npmrc$",                                    "MED",  r"_authToken"),
    (r"(^|/)secrets?\.(ya?ml|json|toml|ini|properties)$", "MED",  r"[=:]"),
    (r"\.tfvars$",                                        "MED",  r"="),
    (r"(^|/)kubeconfig(\.ya?ml)?$",                       "MED",  r"user:"),
    (r"(^|/)\.docker/config\.json$",                      "HIGH", r"auths"),
]

ARCHIVE_EXTS = {".zip", ".jar", ".apk", ".ipa", ".aar", ".war", ".whl", ".nupkg"}
TAR_EXTS = {".tgz", ".tar.gz", ".tar"}
ARCHIVE_MAX_FILE = 50 * 1024 * 1024
ARCHIVE_MAX_ENTRIES = 300
ARCHIVE_MAX_ENTRY = 5 * 1024 * 1024
ARCHIVE_MAX_TOTAL = 100 * 1024 * 1024

# ---------------------------------------------------------------------------
# Compilation (try/except per pattern so one bad regex never aborts a scan)
# ---------------------------------------------------------------------------

def sanitize_group(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name)

FORMAT_RULES, CONTEXT_RULES = [], []
BIG_RX = None

def compile_rules(extra_path=None):
    global BIG_RX
    # repeat calls (importers, selftests) rebuild from scratch instead of doubling the rules
    FORMAT_RULES.clear()
    CONTEXT_RULES.clear()
    rules = list(RULES)
    if extra_path:
        with open(extra_path, "r", encoding="utf-8") as f:
            for r in json.load(f):
                rules.append(R(r["id"], r.get("provider", "custom"), r.get("sev", "MED"),
                               r.get("conf", "FORMAT"), r["rx"], kw=r.get("kw"),
                               kw_any=r.get("kw_any"), tier=r.get("tier", "custom")))
    for r in rules:
        try:
            if r["conf"] == "FORMAT":
                gid = sanitize_group(r["id"]) + "_v"
                rx = re.compile(f"(?P<{gid}>{r['rx']})")
                r["_gid"] = gid
                FORMAT_RULES.append((r, rx))
            else:
                r["_rx"] = re.compile(r["rx"], re.IGNORECASE if "(?i:" in r["rx"] else 0)
                CONTEXT_RULES.append(r)
        except re.error as e:
            print(f"[leakhound][warn] bad regex for rule {r['id']}: {e}", file=sys.stderr)
    BIG_RX = re.compile("|".join(rx.pattern for _, rx in FORMAT_RULES))
    return rules

FILE_RULES_C = []
def compile_file_rules():
    FILE_RULES_C.clear()
    for pat, sev, content in FILE_RULES:
        try:
            FILE_RULES_C.append((re.compile(pat), sev, re.compile(content) if content else None, pat))
        except re.error:
            pass

# ---------------------------------------------------------------------------
# Suppression file — `.leakhoundignore` (like .gitleaksignore)
# ---------------------------------------------------------------------------

IGNORE_FILE = ".leakhoundignore"

def parse_ignore(text: str) -> list:
    """One entry per line: `path`, `rule:path`, `rule:path:line`, or a
    directory (`path/`). A trailing `# comment` is ignored. For fixtures a
    repository cannot scrub out of its own history; a single line takes the
    inline `leakhound:ignore` marker instead."""
    out = []
    for raw in text.splitlines():
        e = re.split(r"\s+#", raw.strip(), maxsplit=1)[0].strip()
        if not e or e.startswith("#"):
            continue
        parts = e.split(":")
        if parts[0] == "filename" and len(parts) >= 3:  # filename-rule ids carry a colon
            parts = ["filename:" + parts[1]] + parts[2:]
        if len(parts) == 1:
            out.append((None, parts[0], None))
        elif len(parts) == 2:
            out.append((parts[0], parts[1], None))
        elif len(parts) == 3 and parts[2].isdigit():
            out.append((parts[0], parts[1], int(parts[2])))
    return out

def load_ignore(repo: str) -> list:
    """Entries of the `.leakhoundignore` blob at the repository HEAD."""
    p = run_git(["show", f"HEAD:{IGNORE_FILE}"], cwd=repo, check=False, timeout=30)
    return parse_ignore(p.stdout.decode(errors="replace")) if p.returncode == 0 else []

# ---------------------------------------------------------------------------
# Hardened git plumbing
# ---------------------------------------------------------------------------

def harden_env() -> dict:
    env = {k: v for k, v in os.environ.items()
           if k in ("PATH", "LANG", "TMPDIR", "HOME", "USER", "LOGNAME")}
    env.update({
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/echo",
        "GIT_EDITOR": ":",
        "GIT_PAGER": "cat",
        "PAGER": "cat",
        "GIT_SSH_COMMAND": "ssh -oBatchMode=yes -oStrictHostKeyChecking=accept-new -oConnectTimeout=15",
    })
    return env

GIT_ENV = None  # set in main()

def run_git(args, cwd=None, timeout=120, check=True):
    p = subprocess.run(["git"] + list(args), cwd=cwd, env=GIT_ENV, timeout=timeout,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if check and p.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:3])}… failed: {p.stderr.decode(errors='replace')[:400]}")
    return p

def parse_target(s: str) -> dict:
    s = s.strip().rstrip("/")
    if os.path.isdir(s):
        return {"platform": "local", "url": "file://" + os.path.abspath(s),
                "name": os.path.basename(os.path.abspath(s)), "owner": ""}
    s2 = s[:-4] if s.endswith(".git") else s
    git_url = s if s.endswith(".git") else s + ".git"
    m = re.match(r"(?:https?)://([^/]+)/(.+)", s2)
    if not m:
        raise SystemExit(f"[leakhound] cannot parse target: {s} (https git URL or local dir expected)")
    host, path = m.groups()
    path = path.split("/tree/")[0].split("/-/")[0].split("/src/")[0].strip("/")
    parts = path.split("/")
    if "github" in host:
        platform, keep = "github", parts[:2]
    elif "gitlab" in host:
        platform, keep = "gitlab", parts[:min(3, len(parts))]
    elif "bitbucket" in host:
        platform, keep = "bitbucket", parts[:2]
    else:
        platform, keep = "git", parts
    return {"platform": platform, "url": git_url, "name": parts[-1],
            "owner": "/".join(parts[:-1])}

def bare_clone(target: dict, workdir: str, include_prs=False) -> str:
    hooks = tempfile.mkdtemp(prefix="lh-hooks-")  # empty hooks dir => hooks can never run
    token = f"{int(time.time())}-{random.randint(1000, 9999)}"
    dest = os.path.join(workdir, f"{sanitize_group(target['name'])}-{token}.git")
    args = ["-c", f"core.hooksPath={hooks}", "-c", "core.fsmonitor=false",
            "-c", "core.untrackedCache=false", "-c", "core.autocrlf=input",
            "-c", "protocol.file.allow=user",
            "-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=true",
            "clone", "--bare", "--quiet", target["url"], dest]
    run_git(args, timeout=900)
    if include_prs and target["platform"] == "github":
        try:
            run_git(["-C", dest, "fetch", "--quiet", "origin",
                     "+refs/pull/*/head:refs/pr/*"], timeout=900)
        except Exception as e:
            print(f"[leakhound][warn] PR refs fetch failed: {e}", file=sys.stderr)
    return dest

def list_objects(repo: str, max_commits: int, deadline: float, stats: dict):
    """One stream: `git rev-list --objects --all --max-count=N`.
    Commit lines have no path; tree/blob lines are '<sha> <path>'."""
    commits, obj_path = [], {}
    p = subprocess.Popen(["git", "rev-list", "--objects", "--all",
                          f"--max-count={max_commits}"], cwd=repo, env=GIT_ENV,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert p.stdout is not None
    for i, raw in enumerate(p.stdout):
        if deadline and i % 5000 == 0 and time.monotonic() > deadline:
            stats["truncated_timeout"] = True
            break
        line = raw.decode(errors="replace").rstrip("\n")
        if " " in line:
            sha, path = line.split(" ", 1)
            if sha not in obj_path:
                obj_path[sha] = path
        else:
            commits.append(line)
    p.wait(timeout=120)
    if p.returncode not in (0, None) and not (commits or obj_path):
        raise RuntimeError("rev-list failed: " + (p.stderr.read() or b"").decode(errors="replace")[:400])
    stats["commits"] = len(commits)
    return commits, obj_path

def stream_blobs(repo: str, obj_path: dict, max_blob_size: int, deadline: float,
                 stats: dict, on_blob):
    """Chunked `git cat-file --batch`; only type=blob is passed to on_blob(sha, path, data)."""
    oids = [(sha, path) for sha, path in obj_path.items()]
    stats["objects"] = len(oids)
    commit_oids = set()
    CHUNK = 200
    total_read = 0
    for i in range(0, len(oids), CHUNK):
        if deadline and time.monotonic() > deadline:
            stats["truncated_timeout"] = True
            break
        chunk = oids[i:i + CHUNK]
        p = subprocess.Popen(["git", "cat-file", "--batch"], cwd=repo, env=GIT_ENV,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL)
        assert p.stdin and p.stdout
        p.stdin.write(b"".join(s.encode() + b"\n" for s, _ in chunk))
        p.stdin.close()
        dead = False
        for sha, path in chunk:
            header = p.stdout.readline()
            if not header:
                dead = True
                break
            parts = header.decode(errors="replace").strip().split()
            if len(parts) < 3 or parts[1] == "missing":
                continue
            sha2, otype, size = parts[0], parts[1], int(parts[2])
            if otype != "blob":
                commit_oids.add(sha2)
                _discard(p.stdout, size + 1)
                continue
            if size == 0:
                p.stdout.read(1)
                continue
            if size > max_blob_size:
                stats["skipped_oversize"] += 1
                _discard(p.stdout, size + 1)
                on_blob(sha2, path, None)   # path-only pass (filename rules)
                continue
            data = p.stdout.read(size)
            p.stdout.read(1)  # trailing newline
            total_read += size
            stats["bytes_scanned"] += size
            stats["blobs"] += 1
            on_blob(sha2, path, data)
        try:
            p.kill()
        except Exception:
            pass
        p.wait(timeout=60)
        if dead:
            break
    # remove tree/commit pseudo entries that slipped into obj_path
    for sha in commit_oids:
        obj_path.pop(sha, None)

def _discard(fh, n: int):
    while n > 0:
        b = fh.read(min(n, 1 << 20))
        if not b:
            return
        n -= len(b)

def attribute_commits(repo: str, blob_shas, cap=200, timeout=900, max_commits=None):
    """first_seen = oldest commit containing the blob.

    One history walk (`git log --all --raw`) rather than one walk per blob:
    the raw diff of every non-merge commit names the blobs it adds or
    changes, so a single pass attributes the whole candidate set. Blobs the
    pass leaves unresolved (reachable only through a merge resolution, say)
    fall back to `--find-object`, capped.
    """
    wanted = set(blob_shas)
    out, found = {}, {}
    args = ["log", "--all", "--raw", "--no-abbrev", "--no-renames", "--no-ext-diff",
            "--format=%x1f%H%x1f%aI%x1f%an%x1f%ae"]
    if max_commits:
        args.append(f"--max-count={max_commits}")
    try:
        p = subprocess.Popen(["git"] + args, cwd=repo, env=GIT_ENV,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        assert p.stdout is not None
        head = None
        for raw in p.stdout:
            line = raw.decode(errors="replace").rstrip("\n")
            if line.startswith("\x1f"):
                head = line[1:].split("\x1f")
            elif line.startswith(":") and head and len(head) == 4:
                # ':<oldmode> <newmode> <oldsha> <newsha> <status>\t<path>'
                fld = line[1:].split()
                if len(fld) >= 5 and fld[3] in wanted:
                    found[fld[3]] = head  # log runs newest→oldest: the last write wins
        p.wait(timeout=timeout)
    except Exception:
        try:
            p.kill()
        except Exception:
            pass
    for sha in list(wanted - set(found))[:cap]:
        try:
            p = run_git(["log", "--all", f"--find-object={sha}",
                         "--format=%H%x1f%aI%x1f%an%x1f%ae", "-n", "2000"],
                        cwd=repo, timeout=120, check=False)
            lines = [l for l in p.stdout.decode(errors="replace").splitlines() if l.strip()]
            if lines:
                head = lines[-1].split("\x1f")
                found[sha] = head
        except Exception:
            continue
    for sha, h in found.items():
        if len(h) == 4:
            out[sha] = {"sha": h[0][:12], "date": h[1], "author": h[2], "email": h[3]}
    return out

# ---------------------------------------------------------------------------
# Scanning engine
# ---------------------------------------------------------------------------

def shannon(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())

def mask(v: str) -> str:
    if len(v) <= 12:
        return v[:2] + "…" + "»"
    return v[:6] + "…" + v[-4:]

class Scanner:
    def __init__(self, opts, stats):
        self.opts = opts
        self.stats = stats
        self.findings = []
        self._seen_spans = set()
        self._seen_vals = set()
        self.ignored = []  # (rule|None, path, line|None) from .leakhoundignore

    def _suppressed(self, rule_id, file, line_no) -> bool:
        for rule, path, line in self.ignored:
            if (rule is None or rule == rule_id) and (line is None or line == line_no):
                if path.endswith("/"):
                    if file.startswith(path):
                        return True
                elif path == file or path == file.lstrip("./"):
                    return True
        return False

    def _add(self, *, rule_id, provider, tier, sev, conf, file, line_no, value,
             snippet, blob_sha=None, note=None):
        if self._suppressed(rule_id, file, line_no):
            self.stats["suppressed_by_ignore_file"] = self.stats.get("suppressed_by_ignore_file", 0) + 1
            return
        if len(self.findings) >= self.opts.max_findings:
            self.stats["truncated_findings_cap"] = True
            return
        key = (file, line_no, value)
        if key in self._seen_vals:
            return
        span_key = (file, line_no, value[:32])
        if span_key in self._seen_spans:
            return
        self._seen_spans.add(span_key)
        self._seen_vals.add(key)
        allowlisted = bool(ALLOWLIST_RX.search(snippet))
        if allowlisted:
            conf = "LOW"
        self.findings.append({
            "id": len(self.findings) + 1, "tier": tier, "rule": rule_id,
            "provider": provider, "severity": sev,
            "confidence": "LOW" if allowlisted else conf,
            "file": file, "line": line_no, "value": value,
            "value_masked": mask(value), "snippet": snippet[:240],
            "entropy": round(shannon(value), 2), "blob_sha": blob_sha,
            "allowlisted": allowlisted, "note": note, "first_seen": None,
            "verified": None,
        })

    def scan_text(self, text: str, path: str, blob_sha):
        stats = self.stats
        stats["files"] += 1
        lines = text.splitlines()
        offsets, off = [], 0
        for l in lines:
            offsets.append(off)
            off += len(l) + 1

        # FORMAT pass — one alternation finditer over the whole blob (fast path)
        if BIG_RX is not None:
            for m in BIG_RX.finditer(text):
                gid = m.lastgroup
                if not gid:
                    continue
                rule_id = gid[:-2]
                rule = RULE_BY_ID.get(rule_id)
                if rule is None:
                    continue
                ln = bisect.bisect_right(offsets, m.start())
                line = lines[ln - 1] if 0 < ln <= len(lines) else ""
                if "leakhound:ignore" in line:  # inline suppression, like gitleaks:allow
                    continue
                self._add(rule_id=rule_id, provider=rule["provider"], tier=rule["tier"],
                          sev=rule["sev"], conf="FORMAT", file=path, line_no=ln,
                          value=m.group(gid), snippet=line.strip(), blob_sha=blob_sha)

        # CONTEXT + ENTROPY pass — per line, keyword-gated
        nline = len(lines)
        for idx, line in enumerate(lines):
            low = line.lower()
            if "leakhound:ignore" in line:  # inline suppression
                continue
            for r in CONTEXT_RULES:
                if r["kw"] and not all(k in low for k in r["kw"]):
                    continue
                if r["kw_any"] and not any(k in low for k in r["kw_any"]):
                    continue
                for m in r["_rx"].finditer(line):
                    g = 1 if m.groups() else 0
                    val = (m.group(g) or m.group(0)).strip().strip('"\'')
                    conf_eff = r["conf"]
                    if r.get("hex_fp") and re.fullmatch(r"[0-9a-f]+", val, re.IGNORECASE):
                        conf_eff = "LOW"  # pure-hex + broad kw = hash/md5 FP signature
                    self._add(rule_id=r["id"], provider=r["provider"], tier=r["tier"],
                              sev=r["sev"], conf=conf_eff, file=path, line_no=idx + 1,
                              value=val, snippet=line.strip(),
                              blob_sha=blob_sha)
            # entropy sweep (stricter on commit/tag messages — they are FP-prone)
            min_len, min_ent = 20, 3.75
            if path.startswith("<commit-msg>") or path.startswith("<tag-msg>"):
                min_len, min_ent = 26, 4.3
            if len(line) < 20000 and any(k in low for k in ENTROPY_KW) and re.search(r"[:=]", line):
                added = 0
                for t in ENTROPY_TOKEN_RX.finditer(line):
                    tok = t.group(0).strip(".=")
                    if len(tok) < min_len or tok.startswith(("http", "//")) or tok.count("/") > 3:
                        continue
                    if not (any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)):
                        continue
                    digits = sum(1 for c in tok if c.isdigit())
                    if digits / max(1, len(tok)) > 0.6:  # numeric-glue commit strings, not secrets
                        continue
                    if shannon(tok) >= min_ent:
                        self._add(rule_id="entropy_generic", provider="generic", tier="entropy",
                                  sev="MED", conf="ENTROPY", file=path, line_no=idx + 1,
                                  value=tok, snippet=line.strip(), blob_sha=blob_sha)
                        added += 1
                        if added >= 2:
                            break
        return nline

    def scan_filename_only(self, path: str, blob_sha):
        for rx, sev, content_rx, pat in FILE_RULES_C:
            if rx.search(path):
                self._add(rule_id=f"filename:{pat}", provider="keystore/file", tier="filename",
                          sev=sev, conf="CONTEXT", file=path, line_no=0,
                          value="(flagged by filename — content not scanned: oversize/binary/archive)",
                          snippet="", blob_sha=blob_sha,
                          note="oversize or binary blob")
                return

    def scan_blob(self, path: str, data, blob_sha):
        name_rules = [(rx, sev, crx, pat) for rx, sev, crx, pat in FILE_RULES_C if rx.search(path)]
        if data is None:  # oversize/binary-skipped
            for _, sev, _, pat in name_rules:
                self._add(rule_id=f"filename:{pat}", provider="keystore/file", tier="filename",
                          sev=sev, conf="CONTEXT", file=path, line_no=0,
                          value="(flagged by filename — oversize blob not read)",
                          snippet="", blob_sha=blob_sha, note="oversize blob")
            return
        # in-memory archive scan (zip family) — content never extracted to disk
        ext = os.path.splitext(path)[1].lower()
        if ext in ARCHIVE_EXTS and len(data) <= ARCHIVE_MAX_FILE and data[:4] == b"PK\x03\x04":
            try:
                zf = zipfile.ZipFile(io.BytesIO(data))
                names = zf.namelist()[:ARCHIVE_MAX_ENTRIES]
                total = 0
                for nm in names:
                    if total > ARCHIVE_MAX_TOTAL:
                        break
                    info = zf.getinfo(nm)
                    if info.file_size > ARCHIVE_MAX_ENTRY:
                        continue
                    self.stats["archive_entries"] += 1
                    inner = zf.read(nm)
                    total += len(inner)
                    self.scan_blob_inner(f"{path}!{nm}", inner, blob_sha)
                return
            except Exception:
                pass  # corrupt/encrypted archive — fall through to plain scan
        elif ext in TAR_EXTS and len(data) <= ARCHIVE_MAX_FILE:
            try:  # npm tarballs / release tarballs — same in-memory discipline
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                    total = 0
                    for m in tf.getmembers()[:ARCHIVE_MAX_ENTRIES]:
                        if total > ARCHIVE_MAX_TOTAL:
                            break
                        if not m.isfile() or m.size > ARCHIVE_MAX_ENTRY:
                            continue
                        fh = tf.extractfile(m)
                        if fh is None:
                            continue
                        inner = fh.read()
                        total += len(inner)
                        self.stats["archive_entries"] += 1
                        self.scan_blob_inner(f"{path}!{m.name}", inner, blob_sha)
                return
            except Exception:
                pass
        self.scan_blob_inner(path, data, blob_sha)

    def scan_blob_inner(self, path: str, data: bytes, blob_sha):
        if b"\x00" in data[:8192]:  # binary
            for _, sev, _, pat in [(rx, s, c, p) for rx, s, c, p in FILE_RULES_C]:
                if re.search(pat, path):
                    self._add(rule_id=f"filename:{pat}", provider="keystore/file",
                              tier="filename", sev=sev, conf="CONTEXT", file=path,
                              line_no=0, value="(binary keystore/credential file by name)",
                              snippet="", blob_sha=blob_sha, note="binary")
                    break
            return
        text = data.decode("utf-8", errors="replace")
        self.scan_text(text, path, blob_sha)
        for rx, sev, crx, pat in FILE_RULES_C:
            if rx.search(path):
                if crx is None or crx.search(text):
                    self._add(rule_id=f"filename:{pat}", provider="keystore/file",
                              tier="filename", sev=sev, conf="CONTEXT", file=path,
                              line_no=0, value=f"(credential file flagged by path: {path})",
                              snippet=text[:200], blob_sha=blob_sha)
                break

RULE_BY_ID = {}

# ---------------------------------------------------------------------------
# Live verification (read-only whoami-style + mutated bogus-value control)
# ---------------------------------------------------------------------------

def http(url, method="GET", headers=None, data=None, timeout=12):
    h = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, method=method, data=data, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read(8192)
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(8192)
        except Exception:
            return e.code, b""
    except Exception:
        return 0, b""

def bearer(k): return {"Authorization": f"Bearer {k}"}

def _body(b): return b.decode(errors="replace").strip()[:200].replace("\n", " ")

def mutate(v: str) -> str:
    if len(v) < 10:
        return v[:-1] + ("0" if v[-1] != "0" else "1")
    mid = len(v) // 2
    repl = "".join(random.choice("0123456789abcdef") for _ in range(4))
    return v[:mid - 2] + repl + v[mid + 2:]

def post_slack_auth_test(v):
    d = urllib.parse.urlencode({"token": v}).encode()
    return http("https://slack.com/api/auth.test", method="POST",
                headers={"Content-Type": "application/x-www-form-urlencoded"}, data=d)

CHECKS = {
    # --- LLM providers (read-only key/account info ONLY — never completions) ---
    "openrouter":    lambda v: http("https://openrouter.ai/api/v1/key", headers=bearer(v)),
    "openai":        lambda v: http("https://api.openai.com/v1/models", headers=bearer(v)),
    "anthropic":     lambda v: http("https://api.anthropic.com/v1/models",
                                     headers={**bearer(v), "anthropic-version": "2023-06-01"}),
    "google_gemini": lambda v: http("https://generativelanguage.googleapis.com/v1beta/models?key=" + urllib.parse.quote(v)),
    "groq":          lambda v: http("https://api.groq.com/openai/v1/models", headers=bearer(v)),
    "xai":           lambda v: http("https://api.x.ai/v1/api-key", headers=bearer(v)),
    "cerebras":      lambda v: http("https://api.cerebras.ai/v1/models", headers=bearer(v)),
    "fireworks":     lambda v: http("https://api.fireworks.ai/inference/v1/models", headers=bearer(v)),
    "mistral":       lambda v: http("https://api.mistral.ai/v1/models", headers=bearer(v)),
    "deepseek":      lambda v: http("https://api.deepseek.com/models", headers=bearer(v)),
    "together":      lambda v: http("https://api.together.xyz/v1/models", headers=bearer(v)),
    "cohere":        lambda v: http("https://api.cohere.com/v1/models", headers=bearer(v)),
    "moonshot":      lambda v: http("https://api.moonshot.cn/v1/models", headers=bearer(v)),
    "dashscope":     lambda v: http("https://dashscope.aliyuncs.com/compatible-mode/v1/models", headers=bearer(v)),
    "huggingface":   lambda v: http("https://huggingface.co/api/whoami-v2", headers=bearer(v)),
    "replicate":     lambda v: http("https://api.replicate.com/v1/account", headers=bearer(v)),
    "zhipu":         lambda v: http("https://open.bigmodel.cn/api/paas/v4/models", headers=bearer(v)),
    "stepfun":       lambda v: http("https://api.stepfun.com/v1/models", headers=bearer(v)),
    "lingyi":        lambda v: http("https://api.lingyiwanwu.com/v1/models", headers=bearer(v)),
    "siliconflow":   lambda v: http("https://api.siliconflow.cn/v1/models", headers=bearer(v)),
    # --- classic providers ---
    "github":         lambda v: http("https://api.github.com/user", headers=bearer(v)),
    "gitlab":         lambda v: http("https://gitlab.com/api/v4/user", headers={"PRIVATE-TOKEN": v}),
    "slack":          post_slack_auth_test,
    "slack_webhook":  lambda v: http(v),
    "stripe":         lambda v: http("https://api.stripe.com/v1/balance", headers=bearer(v)),
    "sendgrid":       lambda v: http("https://api.sendgrid.com/v3/scopes", headers=bearer(v)),
    "mailgun":        lambda v: http("https://api.mailgun.net/v3/domains",
                                    headers={"Authorization": "Basic " + base64.b64encode(f"api:{v}".encode()).decode()}),
    "telegram":       lambda v: http(f"https://api.telegram.org/bot{v}/getMe"),
    "npm":            lambda v: http("https://registry.npmjs.org/-/whoami", headers=bearer(v)),
    "discord_webhook": lambda v: http(v),
}

NEG_STATUSES = {400, 401, 403, 404}   # control must land here to prove validation
DEAD_STATUSES = {401, 403, 404}

# ---------------------------------------------------------------------------
# Balance layer: a key that validates is ALIVE; whether it still has spendable
# credit is a separate verdict. Only providers with a read-only balance endpoint
# get one; everyone else stays "ALIVE" (balance unknown). All read-only.
# ---------------------------------------------------------------------------
BALANCE_CHECKS = {
    "deepseek":    lambda v: http("https://api.deepseek.com/user/balance", headers=bearer(v)),
    "siliconflow": lambda v: http("https://api.siliconflow.cn/v1/user/info", headers=bearer(v)),
    "moonshot":    lambda v: http("https://api.moonshot.cn/v1/users/me/balance", headers=bearer(v)),
    "zhipu":       lambda v: http("https://open.bigmodel.cn/api/monitor/usage", headers=bearer(v)),
}

def _fnum(s):
    try:
        return float(str(s).replace(",", "").strip())
    except (TypeError, ValueError):
        return None

def check_balance(verify_id: str, value: str, pos_body: bytes):
    """Returns (has_credit: bool|None, detail: str|None). None = unknown."""
    if verify_id == "openrouter":
        # /key response already fetched during verification — no extra call
        try:
            d = json.loads(pos_body).get("data", {})
            usage, limit = _fnum(d.get("usage")), _fnum(d.get("limit"))
            if limit is None:
                return True, f"no credit limit set (unlimited); used=${usage if usage is not None else '?'}"
            rem = round(limit - (usage or 0.0), 2)
            return rem > 0, f"${rem} remaining of ${limit} (used ${usage or 0.0})"
        except Exception:
            return None, None
    fn = BALANCE_CHECKS.get(verify_id)
    if fn is None:
        return None, None
    st, body = fn(value)
    if not (200 <= st < 300):
        return None, None
    try:
        j = json.loads(body)
    except Exception:
        return None, None
    if verify_id == "deepseek":
        infos = j.get("balance_infos") or []
        tot = sum(_fnum(i.get("total_balance")) or 0.0 for i in infos)
        cur = (infos[0].get("currency") if infos else "") or ""
        return tot > 0, f"{tot} {cur} (is_available={j.get('is_available')})"
    if verify_id == "siliconflow":
        tot = _fnum(j.get("totalBalance"))
        return (tot or 0) > 0, f"{tot if tot is not None else j.get('balance')} CNY"
    if verify_id == "moonshot":
        j2 = j.get("data", j)
        ab = _fnum(j2.get("available_balance"))
        if ab is None:
            return None, None
        return ab > 0, f"available_balance={ab} (voucher={j2.get('voucher_balance')}, cash={j2.get('cash_balance')})"
    if verify_id == "zhipu":
        raw = body.decode(errors="replace")
        m = re.search(r'(?:balance|quota|remain\w*|total)[\"\':\s]{0,4}([0-9][0-9.,]*)', raw, re.IGNORECASE)
        if not m:
            return None, f"usage endpoint reachable, no balance field parsed: {raw[:120]}"
        val = _fnum(m.group(1))
        return (val or 0) > 0, f"~{m.group(1)} (field: {m.group(0)[:44]})"
    return None, None

# Some providers return HTTP 200 with an in-body error contract (e.g. Slack {"ok":false}).
NEG_BODY_RX = {
    "slack": re.compile(r'"ok"\s*:\s*false|invalid_auth|token_missing|account_inactive'),
}

def _neg(verify_id, st, body, rx_map=NEG_BODY_RX):
    if st in NEG_STATUSES:
        return True
    rx = rx_map.get(verify_id)
    return bool(rx and rx.search(body.decode(errors="replace")))

def verify_key(rule_id, verify_id, value, delay):
    fn = CHECKS.get(verify_id)
    if fn is None:
        return {"verdict": "NOT_CHECKED", "detail": "no read-only verification endpoint configured", "status": None}
    st, body = fn(value)
    if st == 0:
        return {"verdict": "UNVERIFIED", "detail": "network error", "status": None}
    if st == 429:
        time.sleep(2.5)
        st, body = fn(value)
        if st == 429:
            return {"verdict": "UNVERIFIED", "detail": "rate-limited by provider", "status": 429}
    if st in DEAD_STATUSES or _neg(verify_id, st, body):
        return {"verdict": "DEAD", "detail": f"provider rejected key ({st}): {_body(body)}", "status": st}
    if st == 400 and re.search(r"(?i)invalid|api[_ -]?key|credential|authentic|permission", _body(body)):
        # e.g. Gemini answers bad keys with 400 INVALID_ARGUMENT instead of 401
        return {"verdict": "DEAD", "detail": f"provider rejected key (400): {_body(body)}", "status": st}
    if 200 <= st < 300:
        time.sleep(delay)
        stn, bodyn = fn(mutate(value))
        if _neg(verify_id, stn, bodyn):
            if verify_id == "openrouter":
                try:
                    if json.loads(body).get("data", {}).get("disabled"):
                        return {"verdict": "DEAD", "detail": "key flagged disabled/revoked by OpenRouter", "status": st}
                except Exception:
                    pass
            base = f"accepted ({st}) + bogus control rejected ({stn})"
            credit, bal = check_balance(verify_id, value, body)
            if credit is None:
                return {"verdict": "ALIVE", "detail": base + (f" | balance: {bal}" if bal else " | balance: unknown"),
                        "status": st}
            verdict = "ALIVE_WITH_BALANCE" if credit else "ALIVE_ZERO_BALANCE"
            return {"verdict": verdict, "detail": f"{base} | balance: {bal}", "status": st}
        if 200 <= stn < 300:
            return {"verdict": "UNVERIFIED",
                    "detail": "endpoint does NOT reject a bogus key — no auth validation (public endpoint); not claimable",
                    "status": st}
        return {"verdict": "UNVERIFIED", "detail": f"positive ({st}) but control inconclusive ({stn})", "status": st}
    return {"verdict": "UNVERIFIED", "detail": f"unexpected status {st}: {_body(body)}", "status": st}

def _aws_sts(access_key: str, secret_key: str):
    """Read-only STS GetCallerIdentity via SigV4, stdlib only. 200 = pair valid."""
    host, region, service = "sts.amazonaws.com", "us-east-1", "sts"
    amz_date = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    datestamp = amz_date[:8]
    body = "Action=GetCallerIdentity&Version=2011-06-15"
    payload_hash = "UNSIGNED-PAYLOAD"
    canonical_headers = (f"content-type:application/x-www-form-urlencoded\nhost:{host}\n"
                         f"x-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n")
    signed_headers = "content-type;host;x-amz-content-sha256;x-amz-date"
    canonical_request = f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    scope = f"{datestamp}/{region}/{service}/aws4_request"
    string_to_sign = (f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n"
                      f"{hashlib.sha256(canonical_request.encode()).hexdigest()}")
    def _h(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()
    k = _h(_h(_h(_h(("AWS4" + secret_key).encode(), datestamp), region), service), "aws4_request")
    sig = hmac.new(k, string_to_sign.encode(), hashlib.sha256).hexdigest()
    headers = {"Authorization": (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
                                 f"SignedHeaders={signed_headers}, Signature={sig}"),
               "x-amz-date": amz_date, "x-amz-content-sha256": payload_hash,
               "Content-Type": "application/x-www-form-urlencoded"}
    return http("https://sts.amazonaws.com/", method="POST", headers=headers, data=body.encode())

def verify_aws(access_key: str, secret, delay: float) -> dict:
    if not secret:
        return {"verdict": "NOT_CHECKED",
                "detail": "no paired aws_secret_key in same file (±8 lines) — ID alone cannot authenticate",
                "status": None}
    st, body = _aws_sts(access_key, secret)
    if st == 0:
        return {"verdict": "UNVERIFIED", "detail": "network error", "status": None}
    if st in (429, 450):
        time.sleep(3)
        st, body = _aws_sts(access_key, secret)
    b = body.decode(errors="replace")
    if 200 <= st < 300:
        time.sleep(delay)
        stn, _ = _aws_sts(mutate(access_key), mutate(secret))
        if stn in (400, 401, 403):
            return {"verdict": "ALIVE",
                    "detail": f"GetCallerIdentity accepted ({st}) + mutated control rejected ({stn})",
                    "status": st}
        return {"verdict": "UNVERIFIED", "detail": f"accepted ({st}) but control inconclusive ({stn})", "status": st}
    if st in (400, 401, 403):
        if "InvalidClientTokenId" in b:
            return {"verdict": "DEAD", "detail": f"STS rejected pair ({st}): InvalidClientTokenId", "status": st}
        if "SignatureDoesNotMatch" in b:
            return {"verdict": "UNVERIFIED",
                    "detail": "access key recognized but signature mismatch (secret likely rotated) — not usable",
                    "status": st}
        if "Throttling" in b:
            return {"verdict": "UNVERIFIED", "detail": "STS throttled", "status": st}
    return {"verdict": "UNVERIFIED", "detail": f"unexpected STS status {st}: {b[:140]}", "status": st}

def run_verification(findings, delay, cap=60):
    # AWS pairing: AKIA id + 40-char secret in the same file (±8 lines)
    secrets_by_file = {}
    for f in findings:
        if f["rule"] == "aws_secret_key":
            secrets_by_file.setdefault(f["file"], []).append(f)
    for f in findings:
        if f["rule"] == "aws_access_key_id":
            f["_aws_secret"] = next((s["value"] for s in secrets_by_file.get(f["file"], [])
                                     if abs(s["line"] - f["line"]) <= 8), None)
    cands = [f for f in findings
             if not f["allowlisted"] and f["confidence"] in ("FORMAT", "CONTEXT")
             and (RULE_VERIFIED.get(f["rule"]) or f["rule"] == "aws_access_key_id")]
    cands.sort(key=lambda f: (-SEV_ORDER.get(f["severity"], 0), 0 if f["tier"] == "llm" else 1))
    done = 0
    for f in cands:
        if done >= cap:
            f["verified"] = {"verdict": "NOT_CHECKED", "detail": "verification call cap reached", "status": None}
            continue
        if f["rule"] == "aws_access_key_id":
            secret = f.pop("_aws_secret", None)
            f["verified"] = verify_aws(f["value"], secret, delay)
            done += 1
            continue
        f["verified"] = verify_key(f["rule"], RULE_VERIFIED[f["rule"]], f["value"], delay)
        done += 1
    return done

RULE_VERIFIED = {}

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

def md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")[:220]

_SEV_SARIF_LEVEL = {"CRIT": "error", "HIGH": "error", "MED": "warning", "LOW": "note"}

def write_sarif(out_dir, findings):
    """SARIF 2.1.0 for GitHub code scanning / any SARIF consumer (CI-friendly)."""
    rules, results, rule_idx = [], [], {}
    for f in findings:
        rid = f["rule"]
        if rid not in rule_idx:
            rule_idx[rid] = len(rules)
            rules.append({
                "id": f"leakhound/{rid}",
                "name": f["provider"],
                "shortDescription": {"text": f"{f['provider']} credential pattern ({rid})"},
                "fullDescription": {"text": (f"Potential {f['provider']} credential in repository content. "
                                             "Verify liveness read-only; rotate and disclose responsibly.")},
                "defaultConfiguration": {"level": _SEV_SARIF_LEVEL.get(f["severity"], "note")},
                "properties": {"tags": ["security", "secrets", f["tier"],
                                        f["provider"].lower().replace(" ", "-")]},
            })
        verdict = ((f.get("verified") or {}).get("verdict")) or "NOT_CHECKED"
        level = {"ALIVE_WITH_BALANCE": "error", "ALIVE_ZERO_BALANCE": "warning",
                 "ALIVE": "warning"}.get(verdict, "note")
        results.append({
            "ruleId": f"leakhound/{rid}",
            "level": level,
            "message": {"text": f"{f['provider']} candidate ({rid}); verdict={verdict}; {f['value_masked']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"].lstrip("./")},
                                                 "region": {"startLine": max(1, int(f["line"] or 1))}}}],
            "partialFingerprints": {"leakhoundLocation/v1":
                                    hashlib.sha256(f"{f['file']}:{f['line']}:{f['value']}".encode()).hexdigest()[:32]},
            "properties": {"severity": f["severity"], "confidence": f["confidence"],
                           "verdict": verdict, "tier": f["tier"]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "leakhound", "version": TOOL_VERSION,
                                      "informationUri": "https://github.com/gladiator9797/leakhound",
                                      "rules": rules}},
                  "results": results}],
    }
    with open(os.path.join(out_dir, "leakhound.sarif"), "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2, ensure_ascii=False)
    return len(results)

def write_reports(out_dir, target, result, redact):
    findings = result["findings"]
    stats = result["stats"]
    alive = [f for f in findings if f["verified"] and (f["verified"]["verdict"] or "").startswith("ALIVE")]
    alive_bal = [f for f in alive if f["verified"]["verdict"] == "ALIVE_WITH_BALANCE"]
    alive_nob = [f for f in alive if f["verified"]["verdict"] == "ALIVE_ZERO_BALANCE"]
    alive_unk = [f for f in alive if f["verified"]["verdict"] == "ALIVE"]
    dead = [f for f in findings if f["verified"] and f["verified"]["verdict"] == "DEAD"]
    unverified = [f for f in findings if f["verified"] and f["verified"]["verdict"] in ("UNVERIFIED", "NOT_CHECKED")]
    other = [f for f in findings if f["verified"] is None]

    os.makedirs(out_dir, exist_ok=True)
    j = {"tool": "leakhound", "version": TOOL_VERSION, "generated_at": datetime.now(timezone.utc).isoformat(),
         "target": target, "stats": stats,
         "summary": {"alive": len(alive), "dead": len(dead), "unverified": len(unverified), "unverified_other": len(other)}}
    if redact:
        for f in findings:
            f["value"] = f["value_masked"]
    with open(os.path.join(out_dir, "findings.json"), "w", encoding="utf-8") as f:
        json.dump({**j, "findings": findings}, f, indent=2, ensure_ascii=False)

    L = ["# leakhound report", "",
         f"- Target: `{target['url']}` (platform: {target['platform']})",
         f"- Generated: {j['generated_at']}",
         f"- HEAD: `{result.get('head') or 'n/a'}`",
         f"- Scan: commits={stats['commits']} objects={stats['objects']} blobs={stats['blobs']} "
         f"files={stats['files']} bytes={stats['bytes_scanned']/1e6:.1f}MB archive_entries={stats['archive_entries']} "
         f"duration={stats['duration']:.1f}s truncated={stats.get('truncated_timeout', False) or stats.get('truncated_findings_cap', False) or stats.get('budget_hit', False)}",
         "",
         f"**Verdicts: ALIVE_WITH_BALANCE={len(alive_bal)} ALIVE_ZERO_BALANCE={len(alive_nob)} "
         f"ALIVE(bal-unknown)={len(alive_unk)} DEAD={len(dead)} UNVERIFIED={len(unverified)} NOT-LIVE-CHECKED={len(other)}**",
         ""]

    if alive:
        if alive_bal:
            L += ["## ALIVE — WITH BALANCE (validates AND spendable credit — highest priority)", "",
                  "| # | provider | key (FULL) | balance | file:line | introduced | verification |",
                  "|---|----------|------------|---------|-----------|------------|--------------|"]
            for f in alive_bal:
                fs = f.get("first_seen") or {}
                L.append(f"| {f['id']} | {f['provider']} | `{f['value'] if not redact else f['value_masked']}` "
                         f"| {md_escape(f['verified']['detail'].split('balance:',1)[-1])} "
                         f"| `{md_escape(f['file'])}:{f['line']}` | {fs.get('sha','?')} {fs.get('date','?')} "
                         f"{md_escape(fs.get('author','?'))} | {md_escape(f['verified']['detail'])} |")
            L.append("")
        hdr = ("## ALIVE — validates, NO spendable balance / unknown"
               if not alive_unk else "## ALIVE — validates (zero balance / balance unknown)")
        L += [hdr, "",
              "| # | provider | rule | key (masked) | file:line | provider response |",
              "|---|----------|------|--------------|-----------|-------------------|"]
        for f in alive_nob + alive_unk:
            L.append(f"| {f['id']} | {f['provider']} | {f['rule']} | `{f['value_masked']}` "
                     f"| `{md_escape(f['file'])}:{f['line']}` | {md_escape(f['verified']['detail'])} |")
        L.append("")
    if dead:
        L += ["## DEAD / revoked — NOT reportable (rotatable only)", "",
              "| # | provider | rule | key (masked) | file:line | provider response |",
              "|---|----------|------|--------------|-----------|-------------------|"]
        for f in dead:
            L.append(f"| {f['id']} | {f['provider']} | {f['rule']} | `{f['value_masked']}` "
                     f"| `{md_escape(f['file'])}:{f['line']}` | {md_escape(f['verified']['detail'])} |")
        L.append("")
    if unverified:
        L += ["## UNVERIFIED — could not prove liveness (do not report as alive)", "",
              "| # | provider | rule | sev | key (masked) | file:line | reason |",
              "|---|----------|------|-----|--------------|-----------|--------|"]
        for f in unverified:
            det = f["verified"]["detail"] if f["verified"] else "no live check configured"
            L.append(f"| {f['id']} | {f['provider']} | {f['rule']} | {f['severity']} | `{f['value_masked']}` "
                     f"| `{md_escape(f['file'])}:{f['line']}` | {md_escape(det)} |")
        L.append("")
    if other:
        L += ["## Other findings (no live check configured) — masked", "",
              "| # | tier | rule | sev | conf | value (masked) | file:line |",
              "|---|------|------|-----|------|----------------|-----------|"]
        for f in other[:400]:
            L.append(f"| {f['id']} | {f['tier']} | {f['rule']} | {f['severity']} | {f['confidence']} "
                     f"| `{f['value_masked']}` | `{md_escape(f['file'])}:{f['line']}` |")
        if len(other) > 400:
            L.append(f"\n… and {len(other)-400} more (see findings.json)")
        L.append("")

    # explicit negatives (coverage honesty per vault discipline)
    hit_rules = {f["rule"] for f in findings}
    miss_llm = [r["id"] for r in LLM_RULES if r["id"] not in hit_rules]
    L += ["## Negatives (LLM rules with ZERO hits in this scan)", "",
          ", ".join(miss_llm) if miss_llm else "(none — every LLM rule hit)", "",
          "## Notes", "",
          "- Verification is READ-ONLY (whoami/key-info endpoints). No completions/inference calls were made.",
          "- Every ALIVE verdict required a mutated bogus-value control to be rejected by the same endpoint (contrast proof).",
          "- DEAD keys are not reportable; recommend rotation only.",
          "- Scanned repo content was never executed: bare clone, hooks disabled, fsck on, blobs regex-scanned in memory.",
          ""]
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    try:
        write_sarif(out_dir, findings)
    except Exception as e:
        print(f"[leakhound][warn] SARIF write failed: {e}", file=sys.stderr)
    return len(alive)

# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def scan_repo(target, opts) -> dict:
    stats = {"commits": 0, "objects": 0, "blobs": 0, "files": 0, "bytes_scanned": 0,
             "skipped_oversize": 0, "archive_entries": 0, "duration": 0.0}
    t0 = time.monotonic()
    deadline = t0 + opts.timeout if opts.timeout else None
    os.makedirs(opts.work, exist_ok=True)
    print(f"[leakhound] target={target['url']} platform={target['platform']}")
    repo = bare_clone(target, opts.work, include_prs=opts.include_prs)
    print(f"[leakhound] bare clone ok (no checkout — nothing executed)")
    scanner = Scanner(opts, stats)
    scanner.ignored = load_ignore(repo)
    if scanner.ignored:
        print(f"[leakhound] {IGNORE_FILE}: {len(scanner.ignored)} suppression entries (repository HEAD)")

    def scan_one_git(r, prefix=""):
        def on_blob(sha, path, data):
            if deadline and time.monotonic() > deadline:
                stats["truncated_timeout"] = True
                return
            if stats["bytes_scanned"] > opts.max_total_mb * 1_000_000:
                stats["budget_hit"] = True
                scanner.scan_filename_only(prefix + path, sha)
                return
            scanner.scan_blob(prefix + path, data, sha)
        _, obj_path = list_objects(r, opts.max_commits, deadline, stats)
        stream_blobs(r, obj_path, opts.max_blob_size, deadline, stats, on_blob)
        # commit messages are a real leak surface — people paste keys into them
        try:
            p = subprocess.Popen(["git", "log", "--all", "--format=%x00%H%x00%B"], cwd=r,
                                 env=GIT_ENV, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            raw = p.stdout.read(128 * 1024 * 1024)
            p.wait(timeout=120)
            for rec in raw.decode(errors="replace").split("\x00"):
                rec = rec.strip()
                if not rec:
                    continue
                sha, _, msg = rec.partition("\n")
                if sha and 7 <= len(sha) <= 64 and msg.strip():
                    scanner.scan_text(msg, f"{prefix}<commit-msg>{sha[:12]}", None)
        except Exception:
            pass
        # annotated tag messages
        try:
            p = subprocess.Popen(["git", "for-each-ref", "refs/tags",
                                  "--format=%(refname)%00%(contents)"], cwd=r,
                                 env=GIT_ENV, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            raw = p.stdout.read(32 * 1024 * 1024)
            p.wait(timeout=60)
            for rec in raw.decode(errors="replace").split("\x00"):
                rec = rec.strip()
                if not rec:
                    continue
                ref, _, msg = rec.partition("\n")
                if ref and msg.strip():
                    scanner.scan_text(msg, f"{prefix}<tag-msg>{ref.split('/')[-1]}", None)
        except Exception:
            pass

    head = ""
    try:
        head = run_git(["rev-parse", "HEAD"], cwd=repo, check=False).stdout.decode().strip()
    except Exception:
        pass

    scan_one_git(repo)
    # first-seen attribution for candidate findings only
    shas = {f["blob_sha"] for f in scanner.findings if f["blob_sha"]}
    attr = attribute_commits(repo, shas, max_commits=opts.max_commits) if shas else {}
    for f in scanner.findings:
        if f.get("blob_sha") in attr:
            f["first_seen"] = attr[f["blob_sha"]]
    stats["attributed_blobs"] = len(attr)

    if opts.also_wiki and target["platform"] in ("github", "gitlab"):
        try:
            base = target["url"][:-4] if target["url"].endswith(".git") else target["url"]
            wtarget = {**target, "url": base + ".wiki.git", "name": target["name"] + "-wiki"}
            wrepo = bare_clone(wtarget, opts.work)
            print("[leakhound] wiki lane: scanning <repo>.wiki.git")
            scan_one_git(wrepo, "WIKI/")
            wshas = {f["blob_sha"] for f in scanner.findings
                     if f["blob_sha"] and f["first_seen"] is None}
            wattr = attribute_commits(wrepo, wshas) if wshas else {}
            for f in scanner.findings:
                if f.get("blob_sha") in wattr and f["first_seen"] is None:
                    f["first_seen"] = wattr[f["blob_sha"]]
            if not opts.keep:
                shutil.rmtree(wrepo, ignore_errors=True)
        except Exception as e:
            print(f"[leakhound] wiki lane unavailable ({type(e).__name__}) — skipped")

    if not opts.keep:
        shutil.rmtree(repo, ignore_errors=True)

    stats["duration"] = time.monotonic() - t0
    # verification
    nver = 0
    if not opts.no_verify:
        print("[leakhound] verifying liveness (read-only + bogus-value control)…")
        nver = run_verification(scanner.findings, opts.verify_delay)
    print(f"[leakhound] findings={len(scanner.findings)} verified_calls={nver} "
          f"commits={stats['commits']} blobs={stats['blobs']} bytes={stats['bytes_scanned']/1e6:.1f}MB "
          f"duration={stats['duration']:.1f}s")
    return {"findings": scanner.findings, "stats": stats, "head": head, "repo_kept": repo if opts.keep else None}

# ---------------------------------------------------------------------------
# Selftest — synthetic repo with planted (fake) keys, incl. history-only secrets
# ---------------------------------------------------------------------------

def selftest(opts) -> int:  # leakhound:ignore (selftest fixture)
    import string  # leakhound:ignore (selftest fixture)
    rnd = random.Random(1337)  # leakhound:ignore (selftest fixture)
    hexs = lambda n: "".join(rnd.choice("0123456789abcdef") for _ in range(n))  # leakhound:ignore (selftest fixture)
    alnum = lambda n: "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(n))  # leakhound:ignore (selftest fixture)
    upper = lambda n: "".join(rnd.choice(string.ascii_uppercase) for _ in range(n))  # leakhound:ignore (selftest fixture)
    b64 = lambda n: "".join(rnd.choice(string.ascii_letters + string.digits + "/+") for _ in range(n))  # leakhound:ignore (selftest fixture)

    os.makedirs(opts.work, exist_ok=True)  # leakhound:ignore (selftest fixture)
    src = os.path.join(opts.work, f"selftest-src-{int(time.time())}")  # leakhound:ignore (selftest fixture)
    os.makedirs(src)  # leakhound:ignore (selftest fixture)
    def g(*a): run_git(a, cwd=src)  # leakhound:ignore (selftest fixture)

    (open(f"{src}/.env", "w").write(  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
        f"OPENROUTER_API_KEY=sk-or-v1-{hexs(64)}\n"  # leakhound:ignore (selftest fixture)
        f"DEEPSEEK_KEY=sk-{hexs(32)}\n"  # leakhound:ignore (selftest fixture)
        f"DATABASE_URL=postgres://appuser:{alnum(14)}@db.internal.corp:5432/prod\n"  # leakhound:ignore (selftest fixture)
        f"MISTRAL_API_KEY={alnum(32)}\n"))  # leakhound:ignore (selftest fixture)
    (open(f"{src}/config.py", "w").write(  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
        f'OPENAI_API_KEY = "sk-proj-{alnum(43)}"\n'  # leakhound:ignore (selftest fixture)
        f'ANTHROPIC_KEY = "sk-ant-api03-{alnum(60)}"\n'  # leakhound:ignore (selftest fixture)
        f'GEMINI_KEY = "AIzaSy{alnum(33)}"\n'  # leakhound:ignore (selftest fixture)
        f'GROQ_KEY = "gsk_{alnum(40)}"\n'  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
        f'XAI_KEY = "xai-{alnum(30)}"\n'  # leakhound:ignore (selftest fixture)
        f'CEREBRAS_KEY = "csk-{alnum(44).lower()}"\n'  # leakhound:ignore (selftest fixture)
        f'FIREWORKS_KEY = "fw_{alnum(24)}"\n'))  # leakhound:ignore (selftest fixture)
    (open(f"{src}/tokens.txt", "w").write(  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
        f"hf_{alnum(34)}\nr8_{alnum(36)}\npplx-{alnum(40)}\n"  # leakhound:ignore (selftest fixture)
        f"TOGETHER_API_KEY={hexs(64)}\nCOHERE_KEY={alnum(40)}\n"))  # leakhound:ignore (selftest fixture)
    (open(f"{src}/aws.config", "w").write(  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
        f"[default]\naws_access_key_id = AKIA{upper(16)}\n"  # leakhound:ignore (selftest fixture)
        f"aws_secret_access_key = {b64(40)}\n"))  # leakhound:ignore (selftest fixture)
    (open(f"{src}/slack_webhook.txt", "w").write(  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
        f"https://hooks.slack.com/services/T0{alnum(7)}/B0{alnum(7)}/{alnum(24)}\n"))  # leakhound:ignore (selftest fixture)
    (open(f"{src}/id_ed25519", "w").write(  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
        "-----BEGIN OPENSSH PRIVATE KEY-----\n" + b64(120) + "\n-----END OPENSSH PRIVATE KEY-----\n"))  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
    (open(f"{src}/jwt.txt", "w").write(  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
        f"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ{alnum(18)}.{alnum(30)}\n"))  # leakhound:ignore (selftest fixture)

    # .leakhoundignore: rule:path, rule:path:line and directory entries
    sup_groq, sup_xai, sup_fw = "gsk_" + alnum(40), "xai-" + alnum(30), "fw_" + alnum(24)  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
    os.makedirs(f"{src}/fixture")  # leakhound:ignore (selftest fixture)
    (open(f"{src}/suppressed.txt", "w").write(f"{sup_groq}\n{sup_xai}\n"))  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
    (open(f"{src}/fixture/extra.txt", "w").write(f"{sup_fw}\n"))  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
    (open(f"{src}/{IGNORE_FILE}", "w").write(  # leakhound:ignore (selftest fixture)
        "# rule:path, rule:path:line, and a directory entry\n"  # leakhound:ignore (selftest fixture)
        "groq:suppressed.txt\n"  # leakhound:ignore (selftest fixture)
        "xai:suppressed.txt:2\n"  # leakhound:ignore (selftest fixture)
        "fixture/\n"))  # leakhound:ignore (selftest fixture)

    g("init", "-b", "main")
    g("add", "-A")
    g("-c", "user.name=leakhound-selftest", "-c", "user.email=selftest@localhost",
      "commit", "-q", "-m", "seed with creds")
    g("rm", "-q", "aws.config", "slack_webhook.txt")  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
    (open(f"{src}/tokens.txt", "a").write("NOTE=rotated\n"))  # second blob version, born in commit 2
    g("add", "-A")
    g("-c", "user.name=leakhound-selftest", "-c", "user.email=selftest@localhost",
      "commit", "-q", "-m", "remove creds (history-only secrets)")
    c1 = run_git(["rev-parse", "HEAD~1"], cwd=src).stdout.decode().strip()[:12]
    c2 = run_git(["rev-parse", "HEAD"], cwd=src).stdout.decode().strip()[:12]
    v2 = run_git(["rev-parse", "HEAD:tokens.txt"], cwd=src).stdout.decode().strip()

    opts.out = opts.out or os.path.join(opts.work, f"selftest-out-{int(time.time())}")
    print(f"[selftest] synthetic repo: {src}")
    result = scan_repo({"platform": "local", "url": "file://" + os.path.abspath(src),
                        "name": "selftest", "owner": ""}, opts)
    found = {f["rule"] for f in result["findings"]}
    files = {f["file"] for f in result["findings"]}
    need = ["openrouter", "openai_proj", "anthropic", "google_gemini", "groq", "xai",
            "cerebras", "fireworks", "huggingface", "replicate", "perplexity",
            "deepseek", "mistral_api", "together", "cohere",
            "aws_access_key_id", "aws_secret_key", "slack_webhook", "private_key",
            "jwt", "db_uri_creds"]
    missing = [r for r in need if r not in found]
    deleted_ok = any(f.endswith("aws.config") for f in files) and any(f.endswith("slack_webhook.txt") for f in files)  # leakhound:ignore (selftest fixture — synthetic, not a real secret)
    alive = [f for f in result["findings"] if f["verified"] and f["verified"]["verdict"] == "ALIVE"]
    dead = [f for f in result["findings"] if f["verified"] and f["verified"]["verdict"] == "DEAD"]
    # first_seen: every blob attributed, to the commit that actually introduced it
    with_blob = [f for f in result["findings"] if f.get("blob_sha")]
    unattributed = [f for f in with_blob if not f.get("first_seen")]
    wrong_commit = [f for f in with_blob if f.get("first_seen") and
                    f["first_seen"]["sha"] != (c2 if f["blob_sha"] == v2 else c1)]
    attrib_ok = bool(with_blob) and not unattributed and not wrong_commit
    values = {f["value"] for f in result["findings"]}
    ignore_ok = not ({sup_groq, sup_xai, sup_fw} & values) and result["stats"].get("suppressed_by_ignore_file", 0) >= 3
    print(f"[selftest] rules hit: {len(found)}  deleted-file history recovery: {'OK' if deleted_ok else 'FAIL'}  "
          f"first-seen attribution: {'OK' if attrib_ok else 'FAIL'} ({len(with_blob)} blobs, "
          f"{len(unattributed)} unattributed, {len(wrong_commit)} wrong commit)  "
          f"ignore file: {'OK' if ignore_ok else 'FAIL'}")
    print(f"[selftest] verify verdicts: alive={len(alive)} dead={len(dead)} "
          f"unverified={sum(1 for f in result['findings'] if f['verified'] and f['verified']['verdict']=='UNVERIFIED')}")
    if missing or not deleted_ok or not attrib_ok or not ignore_ok:
        print(f"[selftest] FAIL — missing rules: {missing}  deleted_ok={deleted_ok}  "
              f"attribution_ok={attrib_ok}  ignore_ok={ignore_ok}")
        return 3
    print("[selftest] PASS")
    return 0

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    global GIT_ENV, RULE_BY_ID, RULE_VERIFIED
    ap = argparse.ArgumentParser(prog="leakhound", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", help="repo URL (github/gitlab/bitbucket/any https git), local path, or — with --scan-file — a local file/zip to scan directly")
    ap.add_argument("--scan-file", action="store_true",
                    help="scan a local file directly (zip/jar/apk members in-memory, plain text otherwise) — no git involved")
    ap.add_argument("--out", help="output dir (default ./leakhound-out/<name>-<ts>)")
    ap.add_argument("--work", default="./leakhound-work", help="work dir for bare clones")
    ap.add_argument("--no-verify", action="store_true", help="skip live liveness verification")
    ap.add_argument("--verify-delay", type=float, default=0.8, help="delay between provider calls (s)")
    ap.add_argument("--redact", action="store_true", help="redact values even in findings.json")
    ap.add_argument("--llm-only", action="store_true", help="report only LLM-tier findings")
    ap.add_argument("--no-history", action="store_true", help="placeholder: history is always scanned (bare clone)")
    ap.add_argument("--include-prs", action="store_true", help="also fetch GitHub PR head refs")
    ap.add_argument("--also-wiki", action="store_true", help="also scan <repo>.wiki.git (the forgotten wiki repo)")
    ap.add_argument("--max-commits", type=int, default=300000)
    ap.add_argument("--max-blob-size", type=int, default=5 * 1024 * 1024)
    ap.add_argument("--max-total-mb", type=int, default=256, help="soft total bytes budget (MB)")
    ap.add_argument("--timeout", type=int, default=1800, help="wall-clock cap (s)")
    ap.add_argument("--max-findings", type=int, default=20000)
    ap.add_argument("--keep", action="store_true", help="keep the bare clone for inspection")
    ap.add_argument("--rules-extra", help="extra rules JSON file")
    ap.add_argument("--list-rules", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)

    GIT_ENV = harden_env()
    rules = compile_rules(args.rules_extra)
    RULE_BY_ID = {r["id"]: r for r in rules}
    RULE_VERIFIED = {r["id"]: r["verify"] for r in rules if r["verify"]}
    compile_file_rules()

    if args.list_rules:
        print(f"{'id':<24}{'tier':<10}{'sev':<6}{'conf':<9}{'verify':<14}provider")
        for r in rules:
            print(f"{r['id']:<24}{r['tier']:<10}{r['sev']:<6}{r['conf']:<9}{r['verify'] or '-':<14}{r['provider']}")
        print(f"\n{len(rules)} content rules + {len(FILE_RULES)} filename rules + entropy sweep")
        return 0

    if args.selftest:
        return selftest(args)

    if not args.target:
        ap.error("target repo URL (or --selftest / --list-rules) required")

    if args.scan_file:
        p = os.path.abspath(args.target)
        if not os.path.isfile(p):
            return 2
        stats = {"commits": 0, "objects": 0, "blobs": 0, "files": 0, "bytes_scanned": 0,
                 "skipped_oversize": 0, "archive_entries": 0, "duration": 0.0}
        t0 = time.monotonic()
        scanner = Scanner(args, stats)
        ig = os.path.join(os.path.dirname(p), IGNORE_FILE)  # sibling of the scanned file
        if os.path.isfile(ig):
            scanner.ignored = parse_ignore(open(ig, encoding="utf-8").read())
        data = open(p, "rb").read(200 * 1024 * 1024)
        scanner.scan_blob(os.path.basename(p), data, None)
        stats["duration"] = time.monotonic() - t0
        nver = 0
        if not args.no_verify:
            print("[leakhound] verifying liveness (read-only + bogus-value control)…")
            nver = run_verification(scanner.findings, args.verify_delay)
        result = {"findings": scanner.findings, "stats": stats, "head": "", "repo_kept": None}
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        args.out = args.out or os.path.join("leakhound-out", f"scanfile-{ts}")
        n_alive = write_reports(args.out, {"platform": "file", "url": p, "name": os.path.basename(p)}, result, args.redact)
        print(f"[leakhound] scan-file: findings={len(scanner.findings)} verified_calls={nver} duration={stats['duration']:.1f}s")
        print(f"ALIVE={sum(1 for f in scanner.findings if f['verified'] and (f['verified']['verdict'] or '').startswith('ALIVE'))}  report: {args.out}/report.md")
        return 1 if n_alive else 0

    target = parse_target(args.target)
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    args.out = args.out or os.path.join("leakhound-out", f"{sanitize_group(target['name'])}-{ts}")
    result = scan_repo(target, args)

    if args.llm_only:
        result["findings"] = [f for f in result["findings"] if f["tier"] == "llm"]
    alive_n = write_reports(args.out, target, result, args.redact)

    alive_f = [f for f in result["findings"] if f["verified"] and (f["verified"]["verdict"] or "").startswith("ALIVE")]
    print("\n===== SUMMARY =====")
    for f in alive_f[:20]:
        fs = f.get("first_seen") or {}
        print(f"  ALIVE  {f['provider']:<18} {f['value_masked']:<44} {f['file']}:{f['line']} "
              f"({fs.get('sha', '?')} {fs.get('date', '')})")
    print(f"ALIVE={len(alive_f)}  report: {args.out}/report.md  json: {args.out}/findings.json")
    print("Only ALIVE findings are reportable. DEAD = rotation-only. UNVERIFIED = no claim.")
    return 1 if alive_n else 0

if __name__ == "__main__":
    sys.exit(main())
