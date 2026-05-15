# Security Pipeline

An autonomous, multi-agent security scanning pipeline for **authorized targets only**.

Runs on a schedule, discovers real vulnerabilities, generates professional reports, and
submits bug bounty drafts automatically. Requires Python 3.11+. No paid tools needed.

> **Legal requirement:** Only scan targets you own, are enrolled in a bug bounty programme for,
> or have a signed Rules of Engagement document covering.  Never scan unauthorized targets.

---

## Pipeline architecture — 9 agents in sequence

```
┌─────────────────────────────────────────────────────────────────────────────────────┐
│  scheduler.py  ──▶  pipeline.py  ──▶  9 agents run in order                        │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

```
Config files          Environment (.env)
    │                        │
    ▼                        ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  1. ScopeManager                                                             │
│     • Reads owned_domains.yaml, bugbounty.yaml, engagements.yaml            │
│     • Pulls live scope from HackerOne / Bugcrowd APIs (optional)            │
│     • Auto-discovers best programmes by bounty, response time, recency      │
│     Writes ──▶ targets table                                                 │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  2. ReconAgent                                                               │
│     • subfinder + crt.sh certificate transparency → subdomain discovery     │
│     • httpx → confirm live hosts                                             │
│     • gau + waybackurls + katana → URL corpus (historical + active crawl)   │
│     • normalize_urls() → strip tracking params, deduplicate                 │
│     • wafw00f → WAF fingerprinting                                           │
│     • evilwaf → origin IP discovery + WAF bypass hints (if WAF found)       │
│     • naabu → non-standard port discovery                                   │
│     Writes ──▶ db/recon_cache.json  (param_urls, parameters, js_files, waf) │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  3. BugFinder                                                                │
│     • Tech profiling (TechProfiler) → stack-targeted check ordering         │
│     • SPA detection → prevents false positives on React/Vue catch-all apps  │
│     • 50+ non-destructive HTTP checks (see "What the scanner detects")       │
│     • Historical param-URL injection testing (from recon cache)             │
│     • Nuclei template scanning (if installed)                                │
│     Writes ──▶ scans + findings tables                                       │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  4. ZeroDayAgent                                                             │
│     • IQR-robust behavioral baseline per target (6 sample paths)            │
│     • 100–200 mutation probes (boundary values, encoding, path, headers,     │
│       high-value endpoints: GraphQL / SSO / actuator / file-upload)         │
│     • robots.txt safe mode — respects Disallow rules                        │
│     • Deny-list — never probes delete/drop/truncate/reset/purge paths       │
│     • Adaptive backoff — 429/503 triggers exponential delay                 │
│     • Reproducibility gate: anomaly must trigger 2/3 re-probes              │
│     • NVD novelty check — skips if Jaccard similarity to known CVE > 60%   │
│     • Nuclei YAML template stub generated for each confirmed anomaly        │
│     • Webhook alert (ZDA_WEBHOOK_URL) for HIGH anomalies                    │
│     • 24-hour checkpoint resume — skips recently scanned targets            │
│     Writes ──▶ scans + findings (vuln_type="anomaly-*", confidence ≤ 60)    │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  5. PentestAIAgent                                                           │
│     • Calls hexstrike-ai backend (localhost:8888) for tool orchestration    │
│     • Runs nuclei (CVE/misconfig), nikto (server), gobuster (directories)   │
│     • Gracefully skips if backend is unreachable                            │
│     Writes ──▶ scans + findings tables                                       │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  6. BugVerifier                                                              │
│     • FP fingerprint cache — auto-rejects (url, vuln_type) pairs FP'd ≥2×  │
│     • Cross-target noise filter — drops vuln_types on ≥70% of targets      │
│     • Finding deduplication — verifies once per (url_base, vuln_type),      │
│       propagates result to duplicates without extra network calls            │
│     • UA rotation — 5-browser pool, jittered double-probe for HIGH/CRITICAL │
│     • Per-type verifiers: header re-check, CORS re-probe, SQL diff,         │
│       XSS response diff, SPA catch-all detection, JSON structured diff      │
│     • Rejection reasons written to finding.evidence for full audit trail    │
│     Updates ──▶ findings.status = verified | false_positive                  │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  7. ContactFinder                                                            │
│     • Resolves security.txt contact for each target                         │
│     • Falls back to WHOIS abuse contact, then DNS SOA email                 │
│     Updates ──▶ targets.contact_email                                        │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  8. Reporter                                                                 │
│     • HTML + Markdown daily summary report                                   │
│     • Per-target HTML reports                                                │
│     • Bug bounty submission drafts (H1/Bugcrowd format)                     │
│     • Optional auto-submission to HackerOne                                  │
│     Writes ──▶ reports/YYYY-MM-DD/  +  reports table                        │
└──────────────────────────────┬──────────────────────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│  9. IntelligenceAgent                                                        │
│     • Feeds verified/FP outcomes into LearningEngine (confidence tuning)    │
│     • Fetches CISA KEV catalog (24h cache) — alerts on KEV-matched findings  │
│     • Dynamic confidence thresholds per vuln_type from historical TP rates  │
│     • Tech-stack cluster analysis — sibling-target vuln propagation hints   │
│     • Risk scoring: CVSS × KEV (×1.5) × systemic (×1.2), capped at 10      │
│     • Webhook alert (INTEL_WEBHOOK_URL) for KEV-matched HIGH/CRITICAL       │
│     Writes ──▶ reports/YYYY-MM-DD/intelligence_briefing_*.md                │
│               reports/YYYY-MM-DD/intelligence_data_*.json  (machine-read)   │
│               db/intelligence.json  (LearningEngine state)                  │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Database tables

| Table | Written by | Read by |
|---|---|---|
| `targets` | ScopeManager, ReconAgent | BugFinder, ContactFinder, Reporter, IntelligenceAgent |
| `scans` | BugFinder, ZeroDayAgent, PentestAIAgent | Reporter |
| `findings` | BugFinder, ZeroDayAgent, PentestAIAgent | BugVerifier, Reporter, IntelligenceAgent |
| `reports` | Reporter | (output only) |

---

## Installation — step by step

> **All commands below must be run from inside the `security-pipeline` directory.**
> Open a terminal and run this first:
> ```powershell
> cd "C:\Users\Administrator\Downloads\G\security-pipeline"
> ```

### Step 1 — Check Python version

```
python --version
```

You need **Python 3.11 or newer**. Download from https://www.python.org/downloads/ if needed.

### Step 2 — Create and activate a virtual environment

```bash
python -m venv .venv
```

Activate — you must do this every time you open a new terminal:

```bash
# Windows (PowerShell)
.venv\Scripts\Activate.ps1

# Windows (Command Prompt)
.venv\Scripts\activate.bat

# Linux / macOS
source .venv/bin/activate
```

You will see `(.venv)` at the start of your prompt when the environment is active.

### Step 3 — Install dependencies

```bash
pip install -r requirements.txt
```

| Package | Purpose |
|---|---|
| `requests` | All HTTP probing and API calls |
| `sqlalchemy` | ORM for the shared SQLite database |
| `apscheduler` | Daily / interval scheduling |
| `pyyaml` | Config file parsing |
| `python-dotenv` | Loads `.env` credentials |
| `rich` | Coloured terminal log output |
| `tenacity` | Automatic retry with exponential back-off |
| `jinja2` | HTML report template rendering |
| `python-whois` | Abuse contact resolution for targets |

### Step 4 — Create your `.env` credentials file

```bash
# Windows
copy .env.example .env

# Linux / macOS
cp .env.example .env
```

Open `.env` and fill in your values:

```ini
# HackerOne — get from https://hackerone.com/settings/api_token/edit
# Scopes needed: Programs Read, Reports Read, Reports Write
H1_USERNAME=your-h1-username
H1_API_TOKEN=your-api-token

# Bugcrowd — get from https://bugcrowd.com/user/api_keys
BC_API_TOKEN=your-bc-api-token

# Included in every scanner User-Agent header (some programmes require it)
SCANNER_CONTACT_EMAIL=you@yourdomain.com

# Optional: Slack/Discord/HTTP webhook for HIGH anomaly + KEV match alerts
ZDA_WEBHOOK_URL=https://hooks.slack.com/services/XXX/YYY/ZZZ
INTEL_WEBHOOK_URL=https://hooks.slack.com/services/XXX/YYY/ZZZ
```

### Step 5 — Configure your targets

**`config/owned_domains.yaml`** — your own infrastructure

```yaml
default_contact_email: "security@yourcompany.com"
domains:
  - "yourcompany.com"
  - "api.yourcompany.com"
  - "staging.yourcompany.com"
```

**`config/bugbounty.yaml`** — HackerOne / Bugcrowd programmes

```yaml
hackerone:
  programs:
    - handle: "shopify"
    - handle: "github"
```

**`config/engagements.yaml`** — red-team clients with signed RoE

```yaml
engagements:
  - id: "ENG-2026-001"
    client: "ACME Corporation"
    client_contact_email: "cto@acmecorp.example"
    in_scope:
      - "acmecorp.example"
      - "*.acmecorp.example"
    out_of_scope:
      - "mail.acmecorp.example"
```

### Step 6 — Verify the setup

```bash
python pipeline.py
```

Watch the terminal output — each agent logs its start and finish.
Results appear in `reports/YYYY-MM-DD/` and logs in `logs/`.

### Step 7 — Start the scheduler

```bash
# Run daily at 02:00 UTC (default)
python scheduler.py

# Run at a specific hour
python scheduler.py --hour 6

# Run every N hours
python scheduler.py --interval-hours 6

# Run immediately then schedule
python scheduler.py --run-now
```

---

## HackerOne setup

### Option A — Manual programme list

```yaml
hackerone:
  programs:
    - handle: "shopify"
    - handle: "github"
    - handle: "twitter"
```

### Option B — Auto-discovery with filtering

```yaml
hackerone:
  auto_discover:
    enabled: true
    bounty_only: true           # Drop VDP / acknowledgement-only programmes
    open_submissions: true      # Drop closed programmes
    sort_by: "max_bounty"       # max_bounty | response_time | recent | reports_resolved
    max_programs: 10            # 0 = no limit
    min_response_efficiency: 50 # 0–100; 50 = medium speed; 80 = fast only
    min_max_bounty: 500         # USD minimum top bounty

  # Always included regardless of auto_discover settings
  programs:
    - handle: "a-specific-programme-i-always-want"
```

**How auto-discovery works:**

```
1. GET /v1/hackers/me/programs → every programme you've ever submitted to
2. Filter by bounty_only, open_submissions, min_response_efficiency, min_max_bounty
3. Sort by chosen criterion (max_bounty fetches each programme's bounty table)
4. Take top max_programs entries
5. For each: GET /v1/hackers/programs/{handle}/structured_scope → in-scope assets
6. Upsert assets as scan targets
```

**Common configurations:**

```yaml
# Highest-paying open programmes
auto_discover: { enabled: true, bounty_only: true, sort_by: "max_bounty",
                 max_programs: 10, min_max_bounty: 1000 }

# Fastest-responding programmes
auto_discover: { enabled: true, sort_by: "response_time",
                 min_response_efficiency: 70, max_programs: 15 }

# Fresh targets others haven't scanned yet
auto_discover: { enabled: true, sort_by: "recent",
                 max_programs: 20, min_max_bounty: 200 }
```

### Getting your HackerOne API token

1. Log into HackerOne
2. Go to **Settings → API Token** (https://hackerone.com/settings/api_token/edit)
3. Click **Create API token**, give it a name like "security-pipeline"
4. Select scopes: **Programs: Read**, **Reports: Read**, **Reports: Write**
5. Copy the token into `.env` as `H1_API_TOKEN`
6. Set `H1_USERNAME` to your HackerOne slug (shown in your profile URL)

---

## Running specific sources only

```bash
python pipeline.py --source owned       # only your own infrastructure
python pipeline.py --source bugbounty   # only bug bounty targets
python pipeline.py --source engagement  # only engagement targets

# Scan a custom list of domains from a file
python pipeline.py --domains domains.txt
```

**domains.txt format:**

```
# Programme name (optional metadata)
# program: shopify
example.com
api.example.com

# Custom header for researcher identification
# header: X-HackerOne-Researcher: yourhandle
shop.example.com
```

---

## What the scanner detects

### Security headers and TLS
- Missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy
- HSTS max-age below 180 days
- Expired or expiring SSL certificates / TLS handshake errors

### Credentials and secrets
Scans homepage HTML, linked JS files, and inline `<script>` blocks for:
- GitHub tokens (PAT, OAuth, app, fine-grained)
- AWS access key IDs
- OpenAI, Anthropic, Slack, Stripe, Google, Sentry, Datadog API keys
- Private key material (RSA/EC PEM blocks)
- JWT tokens, npm, PyPI, Docker Hub tokens

### Exposed files and admin panels
40+ sensitive paths checked:
- `.git/HEAD`, `.git/config` — full source code reconstruction
- `.env`, `.env.production`, `.aws/credentials`
- `docker-compose.yml`, `dump.sql`, `backup.zip`, `secrets.json`
- Jenkins, Grafana, Kibana, Jupyter, Prometheus admin panels
- Spring Boot Actuator (`/actuator/env`, `/actuator/heapdump`)
- Kubernetes API, Laravel Telescope, Rails info, Go pprof

### Injection and logic
- SQL injection error canary (safe single-quote probe)
- XSS reflection canary (safe unique-string probe — checks reflection, not execution)
- SSTI arithmetic canary — `{{7*7777}}` → checks for `54439` in response
- CRLF header injection
- CORS: wildcard, arbitrary-origin+credentials, null origin, prefix/suffix bypass
- Open redirect (10+ common parameter names)
- LLM/AI prompt injection (7 field-name variants)

### Attack surface mapping
- GraphQL introspection enabled
- Source map exposure (`.js.map` files)
- SSRF-prone parameter names
- OAuth misconfiguration (missing state, off-domain redirect_uri)
- Web cache poisoning surface / HTTP request smuggling indicators
- CI/CD config file exposure (Travis, CircleCI, GitHub Actions, Jenkins)
- File upload endpoints, race condition surface
- IDOR surface (numeric IDs and UUIDs in page links)
- Directory listing across 18 common paths
- WordPress-specific paths

### Subdomain discovery
- 29 common prefix probes
- crt.sh certificate transparency lookup (no API key required)
- Subdomain takeover via dangling CNAME (28 service fingerprints)

### Anomaly-based (ZeroDayAgent)
- IQR-robust behavioral baseline per target (resists outlier poisoning)
- 100–200 mutation probes — risk-scaled (more on HIGH/CRITICAL-dense targets)
- 64 high-value endpoint paths (GraphQL, file upload, SSO, actuator, debug)
- Evolutionary mutation — breeds from anomaly survivors
- Reproducibility gate: anomaly must trigger 2/3 re-probes
- NVD CVE novelty check — skips if Jaccard similarity > 60%
- Findings held at confidence ≤ 60 — human review required

---

## Output files

```
reports/
└── 2026-05-14/
    ├── daily_summary_2026-05-14.html
    │     Full HTML report — all targets, all verified findings, CVSS scores
    │
    ├── daily_summary_2026-05-14.md
    │     Markdown version — paste into Confluence, Jira, or GitHub issues
    │
    ├── target_yourcompany_com.html
    │     Per-target HTML report
    │
    ├── intelligence_briefing_2026-05-14.md
    │     Daily intelligence summary:
    │       • Checks ranked by true-positive rate
    │       • Dynamic confidence thresholds per vuln type
    │       • CISA KEV matches — findings with CVEs actively exploited
    │       • Tech-stack cluster candidates (sibling-target vuln hints)
    │       • Risk-ranked top findings (CVSS × KEV × systemic multipliers)
    │       • Trending vulnerability classes this week
    │       • Cross-target systemic patterns
    │
    ├── intelligence_data_2026-05-14.json
    │     Machine-readable JSON — all above data plus dynamic thresholds,
    │     KEV entry details, cluster insights. For SIEM / dashboard ingest.
    │
    ├── bugbounty_drafts/
    │   └── programme-handle.md
    │         Formatted submission ready to paste into HackerOne / Bugcrowd
    │         Includes: title, severity, CVSS, steps to reproduce, impact
    │
    ├── nuclei_templates/
    │   └── zda-example-com-12345.yaml
    │         Nuclei YAML stub auto-generated for each confirmed anomaly
    │
    └── engagements/
        └── client_name_2026-05-14.md
              Professional client report with executive summary

db/
├── findings.db           SQLite — all targets, scans, findings, reports
├── recon_cache.json      URL corpus, WAF info, parameters, JS files per domain
├── baselines.json        IQR-robust behavioral baselines per target
├── zda_checkpoint.json   ZeroDayAgent 24-hour resume state
├── kev_cache.json        CISA KEV catalog (refreshed every 24 hours)
├── verifier_fp_cache.json  FP fingerprint cache (url+vuln_type pairs FP'd ≥2×)
├── cve_cache.json        NVD CVE API response cache
└── intelligence.json     LearningEngine state (confidence calibration)

logs/
└── pipeline.log          Timestamped log of every agent run
```

---

## Confidence scoring

Every finding carries a confidence value (0–100):

| Range | Meaning | Example |
|---|---|---|
| 90–99 | Near-certain | SSL certificate expired; header definitively absent |
| 70–89 | High | CORS arbitrary-origin confirmed; secret pattern in JS |
| 50–69 | Moderate | SQL error canary triggered; needs manual context |
| 25–49 | Surface | IDOR-shaped URLs found; needs two-account test |
| 0–24 | Weak signal | Low-priority informational surface |

**BugVerifier adjustments:**
- Confirmed on re-probe → **+20** (capped at 99)
- Failed re-probe → **–30** (marked `false_positive`)

**LearningEngine adjustments (per check type, after ≥5 samples):**
- TP rate ≥ 85% → **+20** confidence
- TP rate ≥ 70% → **+10**
- FP rate ≥ 80% → **–30**
- FP rate ≥ 60% → **–15**

**ZeroDayAgent:** anomalies capped at **60** — manual confirmation required before reporting.

**Dynamic thresholds:** IntelligenceAgent computes a per-vuln-type acceptance threshold
(base 85 ± adjustment based on historical TP rate) so noisy check types get stricter
filtering automatically.

---

## Notifications and webhooks

### ZeroDayAgent alerts (`ZDA_WEBHOOK_URL`)
A JSON POST is sent for every HIGH anomaly that passes the reproducibility gate.

```json
{
  "text": "[ZDA] HIGH anomaly on `example.com`\nURL: https://...\nScore: 0.82  HTTP 500",
  "domain": "example.com",
  "url": "https://example.com/...",
  "score": 0.82,
  "severity": "HIGH",
  "source": "high-value-path"
}
```

### IntelligenceAgent alerts (`INTEL_WEBHOOK_URL`)
Sent when any HIGH/CRITICAL verified finding matches the CISA KEV catalog.

```json
{
  "event": "kev_match",
  "date": "2026-05-14",
  "alert_count": 2,
  "findings": [
    { "id": 42, "vuln_type": "exposed-spring-actuator", "severity": "HIGH",
      "risk_score": 10.0, "kev_matched": true, "systemic": false }
  ]
}
```

Both webhook endpoints accept Slack incoming webhooks, Discord webhooks, or any JSON HTTP endpoint. If both `ZDA_WEBHOOK_URL` and `INTEL_WEBHOOK_URL` point to the same Slack channel, ZDA alerts will include the full `text` field for Slack formatting; IntelligenceAgent alerts use structured JSON only.

---

## Optional tools (auto-detected if in PATH)

### nuclei
Fast CVE/misconfiguration scanner from ProjectDiscovery. The pipeline runs all Python checks
without nuclei — it adds an extra layer of CVE template coverage.

```bash
# Windows — download from https://github.com/projectdiscovery/nuclei/releases
# Extract nuclei.exe to a PATH directory, then:
nuclei -update-templates

# Linux / macOS
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
nuclei -update-templates
```

### subfinder, httpx, gau, waybackurls, katana, wafw00f, naabu
Passive/active recon tools from ProjectDiscovery and Go ecosystem.
All are optional — ReconAgent falls back to empty results if they are not installed.

```bash
# Install all at once (Linux / macOS, requires Go)
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
go install -v github.com/tomnomnom/waybackurls@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
pip install wafw00f
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
```

On Windows, use the same Go install commands. Binaries end up in `%GOPATH%\bin` which
should be in your PATH.

---

## Rate limiting

All network requests across all agents go through a shared token-bucket rate limiter:

- **≤ 8 requests per 10 seconds** per domain (shared across all agents and checks)
- Automatic back-off on HTTP 429 responses
- ZeroDayAgent: per-target adaptive exponential backoff (`2^n + jitter`, max 120s)
- BugVerifier: 0.5 s pause between verifications; jittered double-probe for HIGH/CRITICAL
- ZeroDayAgent reproducibility: random 0.3–0.9 s jitter between re-probes
- ScopeManager: 1.5 s pause between H1 API calls during auto-discovery
- NVD CVE API: 6.5 s minimum between calls (free tier: 5 req / 30 s)

Do not reduce these delays — aggressive scanning can get your IP blocked and violates
most bug bounty programme policies.

---

## Service installation

### Windows — NSSM

```powershell
$python = "C:\path\to\security-pipeline\.venv\Scripts\pythonw.exe"
$script = "C:\path\to\security-pipeline\scheduler.py"
$dir    = "C:\path\to\security-pipeline"

nssm install SecurityPipeline $python
nssm set SecurityPipeline AppParameters $script
nssm set SecurityPipeline AppDirectory  $dir
nssm set SecurityPipeline AppStdout     "$dir\logs\service-out.log"
nssm set SecurityPipeline AppStderr     "$dir\logs\service-err.log"
nssm set SecurityPipeline AppEnvironmentExtra "PYTHONUNBUFFERED=1"
nssm start SecurityPipeline

nssm status SecurityPipeline   # check
nssm stop SecurityPipeline     # stop
nssm restart SecurityPipeline  # restart
```

### Linux — systemd

```ini
# /etc/systemd/system/security-pipeline.service
[Unit]
Description=Security Scanning Pipeline
After=network.target

[Service]
Type=simple
User=scanner
WorkingDirectory=/opt/security-pipeline
ExecStart=/opt/security-pipeline/.venv/bin/python scheduler.py
Restart=always
RestartSec=30
EnvironmentFile=/opt/security-pipeline/.env
StandardOutput=append:/opt/security-pipeline/logs/service.log
StandardError=append:/opt/security-pipeline/logs/service.log

[Install]
WantedBy=multi-user.target
```

```bash
useradd -r -s /bin/false scanner
chown -R scanner:scanner /opt/security-pipeline
systemctl daemon-reload
systemctl enable --now security-pipeline
journalctl -u security-pipeline -f
```

---

## Project structure

```
security-pipeline/
│
├── pipeline.py                   Orchestrator — 9 agents in sequence, per-agent timing
├── scheduler.py                  APScheduler — daily or interval scheduling
├── requirements.txt              Python dependencies
├── .env.example                  Credentials template
│
├── agents/
│   ├── scope_manager.py          Target loading; H1/Bugcrowd API; auto-discovery
│   ├── recon_agent.py            Subdomains (subfinder + crt.sh); URL corpus; WAF
│   ├── bug_finder.py             50+ HTTP checks; tech profiling; SPA detection
│   ├── zero_day_agent.py         IQR baseline + mutation probes; reproducibility gate
│   ├── pentest_ai_agent.py       nuclei + nikto + gobuster via hexstrike backend
│   ├── bug_verifier.py           Per-type verifiers; FP cache; deduplication; UA rotation
│   ├── contact_finder.py         security.txt / WHOIS / DNS abuse contact resolution
│   ├── reporter.py               HTML/Markdown/H1 report generation + auto-submission
│   └── intelligence_agent.py     LearningEngine + CISA KEV + risk scoring + briefing
│
├── core/
│   ├── database.py               SQLAlchemy models (Target, Scan, Finding, Report)
│   ├── logger.py                 Structured logging with Rich coloured output
│   ├── rate_limiter.py           Token-bucket limiter shared across all agents
│   ├── tools.py                  nuclei subprocess wrapper
│   ├── intelligence.py           TechProfiler + LearningEngine + dynamic thresholds
│   ├── h1_patterns.py            Attack narratives and H1 bounty references
│   ├── behavioral_baseline.py    IQR-robust baseline + cache (db/baselines.json)
│   ├── mutation_engine.py        35 boundary payloads; encoding; high-value paths; evolutionary
│   ├── novelty_checker.py        NVD CVE Jaccard similarity check + local cache
│   ├── recon_tools.py            subfinder, httpx, gau, katana, crt.sh, normalize_urls
│   └── subdomain_takeover.py     Dangling CNAME checker (28 service fingerprints)
│
├── config/
│   ├── owned_domains.yaml        Your own infrastructure
│   ├── bugbounty.yaml            H1/Bugcrowd programmes + auto-discovery settings
│   └── engagements.yaml          Red-team clients — requires signed RoE
│
├── tools/
│   └── evilwaf/                  WAF bypass tool (origin IP discovery + vulnerability scan)
│
└── db/                           Created on first run
    ├── findings.db               SQLite database
    ├── recon_cache.json          URL corpus + WAF + parameters + JS files per domain
    ├── baselines.json            Behavioral baselines per target
    ├── zda_checkpoint.json       ZeroDayAgent resume checkpoint
    ├── kev_cache.json            CISA KEV catalog (24h TTL)
    ├── verifier_fp_cache.json    False-positive fingerprint cache
    ├── cve_cache.json            NVD API response cache
    └── intelligence.json         LearningEngine confidence calibration state
```

---

## Troubleshooting

**`ModuleNotFoundError`** — virtual environment not activated. Run `.venv\Scripts\Activate.ps1` first.

**`No targets found`** — config files have placeholder values. Edit `config/owned_domains.yaml`
and add at least one domain under `domains:`.

**`H1 API error: 401`** — wrong credentials. Check `H1_USERNAME` and `H1_API_TOKEN` in `.env`.
Make sure the token has Programs Read scope.

**`H1 auto-discover: no programmes returned`** — you haven't submitted a report yet,
so `/v1/hackers/me/programs` returns nothing. Use the manual `programs:` list instead.

**`nuclei not found`** — optional tool. The pipeline runs all Python checks without it.

**`sqlite3.OperationalError: unable to open database`** — `db/` directory doesn't exist.
Run `python pipeline.py` once to create it, or `mkdir db`.

**`ZeroDayAgent: skipping (checkpointed X.Xh ago)`** — normal behaviour. The agent skips
targets scanned within the last 24 hours. Delete `db/zda_checkpoint.json` to force a full
rescan.

**`crt.sh: timed out`** — crt.sh is rate-limited or temporarily unavailable. ReconAgent
continues with subfinder results only. No action needed.

**`CISA KEV fetch failed`** — the KEV catalog could not be refreshed. The pipeline continues
without KEV matching for this run. Check internet connectivity.

**Scan produces no findings** — either the target is well-hardened (good!) or unreachable.
Check `logs/pipeline.log` for connection errors.

---

## Security notes

- All probes are **read-only and non-destructive** — no write operations, no command execution,
  no destructive payloads are ever sent.
- Secrets found in responses are **redacted** in stored evidence: only the first 6 and last 4
  characters are kept. The real value is never logged.
- The `.env` file is listed in `.gitignore` and must never be committed to version control.
- ZeroDayAgent anomalies are held at **confidence ≤ 60** — they require human validation
  before any bug report is submitted.
- **Deny-list**: ZeroDayAgent never probes paths containing `delete`, `drop`, `truncate`,
  `reset`, `purge`, `wipe`, `format`, `flush`, `erase`, or `shutdown`.
- **robots.txt safe mode**: ZeroDayAgent fetches and respects `Disallow` rules for path mutations.
- Never scan a domain not covered by one of the three config files.

---

## Suggested improvements

These are the highest-impact next steps for making the pipeline even stronger:

| Priority | Improvement | Effort |
|---|---|---|
| High | **Interactsh integration** — replace XSS/SSRF canaries with out-of-band OAST callbacks for blind vulnerability detection | Medium |
| High | **Swagger/OpenAPI param extraction** — auto-generate targeted mutation payloads from `/openapi.json` discovered by BugFinder | Low |
| High | **Parallel target scanning** — run BugFinder checks against multiple targets concurrently with `ThreadPoolExecutor`; current sequential scan is the main speed bottleneck | Medium |
| Medium | **urlscan.io integration** — add to ReconAgent alongside crt.sh for even broader URL corpus without an API key | Low |
| Medium | **Screenshot capture** — run `gowitness` or `chromium --headless` on live targets; visual evidence dramatically improves report quality | Medium |
| Medium | **STIX 2.1 export** — add to IntelligenceAgent alongside the existing JSON export for SIEM / threat intelligence platform ingest | Low |
| Medium | **Per-programme custom headers** — H1 programmes sometimes require `X-HackerOne-Researcher: handle`; wire this through to all agents automatically from scope_rules | Low |
| Low | **ExploitDB integration** — complement CISA KEV with ExploitDB lookup to catch public exploit availability earlier | Low |
| Low | **Distributed scanning** — split targets across multiple scanner instances sharing one database; blocked by SQLite single-writer limit (migrate to PostgreSQL first) | High |
| Low | **Headless browser crawl** — add Playwright/Puppeteer to ReconAgent for JavaScript-heavy SPAs that katana misses | High |
