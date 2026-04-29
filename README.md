# ⚡ CTIA — Automated Threat Intelligence Aggregator

> A production-ready Python CLI tool for SOC analysts that automatically collects, enriches, scores, and reports on Indicators of Compromise (IOCs) from multiple free threat intelligence feeds.

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![GitHub Actions](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=github-actions)](https://github.com/features/actions)

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        ctia.py  (CLI)                           │
│              run │ lookup │ stats                                │
└──────────────────┬──────────────────────────────────────────────┘
                   │
     ┌─────────────▼─────────────┐
     │        fetcher.py         │  ← OTX · URLhaus · AbuseIPDB
     └─────────────┬─────────────┘
                   │  raw dicts
     ┌─────────────▼─────────────┐
     │       normalizer.py       │  ← regex type detection
     │       deduplicator        │    private IP filter
     └─────────────┬─────────────┘
                   │  canonical IOC dicts
     ┌─────────────▼─────────────┐
     │        database.py        │  ← SQLite (data/iocs.db)
     └──────┬──────────┬─────────┘
            │          │
  ┌─────────▼──────┐  ┌▼──────────────────┐
  │  enricher.py   │  │    reporter.py     │
  │  VirusTotal v3 │  │  HTML + JSON out   │
  └────────────────┘  └────────────────────┘
            │                   │
       scorer.py          reports/
    (severity 1-10)    YYYY-MM-DD.html
                         latest.json
```

---

## Prerequisites

- **Python 3.10+** ([download](https://www.python.org/downloads/))
- Free API keys from:
  - 🔵 [AlienVault OTX](https://otx.alienvault.com/api) — Pulse subscriptions
  - 🟠 [AbuseIPDB](https://www.abuseipdb.com/api) — IP blacklist
  - 🟢 [VirusTotal](https://www.virustotal.com/gui/my-apikey) — IOC enrichment
- URLhaus requires **no API key** (fully public)

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/ctia.git
cd ctia

# 2. (Recommended) Create a virtual environment
python -m venv .venv
source .venv/bin/activate        # Linux/macOS
.venv\Scripts\activate           # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure API keys
# Edit config.yaml and replace the placeholder values with your real keys
nano config.yaml
```

---

## GitHub Setup

### Step 1 — Push this repo to GitHub

After creating a new repo on [github.com](https://github.com/new), run:

```bash
git add .
git commit -m "feat: initial CTIA project"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/ctia.git
git push -u origin main
```

> Replace `YOUR_USERNAME` with your actual GitHub username.

---

### Step 2 — Add your API keys as GitHub Secrets

Go to your GitHub repo → **Settings → Secrets and variables → Actions → New repository secret**

Add these secrets exactly:

| Secret Name    | Value                                  |
|----------------|----------------------------------------|
| `OTX_KEY`      | Your AlienVault OTX API key            |
| `URLHAUS_KEY`  | Your URLhaus Auth-Key (from auth.abuse.ch) |
| `ABUSEIPDB_KEY`| Your AbuseIPDB API key                 |
| `VT_KEY`       | Your VirusTotal API key                |

> **Never** paste your real keys anywhere else in the repo. They must only live in `config.yaml` locally and in GitHub Secrets in the cloud.

---

### Step 3 — Enable GitHub Actions

Go to your repo → **Actions** tab → click  
**"I understand my workflows, go ahead and enable them"**

---

### Step 4 — Enable GitHub Pages (for live report hosting)

Go to repo → **Settings → Pages → Source**:  
Select **"Deploy from a branch"** → Branch: `main` → Folder: `/reports` → Save

Your live report will be available at:
```
https://YOUR_USERNAME.github.io/ctia/
```

---

### Step 5 — Trigger first run manually

Go to **Actions → Daily CTI Report → Run workflow → Run workflow** (green button).  
This runs the full pipeline immediately without waiting for 07:00 UTC.

---

## Configuration

Edit `config.yaml` (copy from `config.yaml.example`):

```bash
cp config.yaml.example config.yaml
# then edit config.yaml with your real keys
```

```yaml
apis:
  otx:
    key: "YOUR_OTX_KEY"
  abuseipdb:
    key: "YOUR_ABUSEIPDB_KEY"
  virustotal:
    key: "YOUR_VT_KEY"

settings:
  db_path: "data/iocs.db"
  report_dir: "reports/"
  severity_high: 7
  severity_medium: 4
```

> ⚠️ **Never commit `config.yaml`** — it is in `.gitignore` by default.

---

## Usage

### Full Pipeline Run

Fetches all feeds, enriches with VirusTotal, and generates today's report:

```bash
python ctia.py run
```

**Expected output:**
```
╭──────────────────────────────────────────────────────╮
│  ⚡ CTIA — Automated Threat Intelligence Aggregator  │
│  Run started at 2026-01-15T07:00:00+00:00            │
╰──────────────────────────────────────────────────────╯

Phase 1/5 — Fetching threat feeds…
  ✓ Collected 1847 raw indicators

Phase 2/5 — Normalising indicators…
  ✓ Normalised 1203 valid IOCs

Phase 3/5 — Deduplicating…
  ✓ 987 unique IOCs after deduplication

Phase 4/5 — Inserting into database…
  ✓ 412 new IOCs inserted  575 already in DB

Phase 5/5 — Enriching via VirusTotal…
  ⠿ Enriching IOCs via VirusTotal ━━━━━━━━━ 100%  1:15

✓ Report saved to: reports/2026-01-15.html
```

---

### Single IOC Lookup

```bash
python ctia.py lookup --type ip --ioc 185.220.101.47
```

**Expected output:**
```
╭──────────────────────╮
│ Field   │ Value      │
├─────────┼────────────┤
│ IOC     │ 185.220... │
│ Type    │ ip         │
│ Severity│ 9          │
│ VT Ratio│ 82/94      │
│ Country │ DE         │
│ ASN     │ AS60729... │
│ Tags    │ tor, c2    │
╰─────────┴────────────╯
```

---

### Database Statistics

```bash
python ctia.py stats
```

---

## Severity Scoring

Each IOC receives a **1–10 severity score** from four weighted signals:

| Component | Weight | Rationale |
|-----------|--------|-----------|
| VT detections | 40% | Objective crowd-sourced AV signal |
| Multi-source sightings | 25% | Cross-feed confirmation raises confidence |
| Recency (age) | 20% | Fresh IOCs are more likely active |
| Threat tags | 15% | C2/ransomware vs spam indicates danger level |

```
score = (vt_score/10 × 4.0) + (sources/3 × 2.5) + age_score + tag_score
```

Clamped to **[1, 10]** and mapped to tiers: **High ≥ 7**, **Medium 4–6**, **Low 1–3**.

---

## Project Structure

```
ctia/
├── ctia.py              ← CLI entry point (argparse)
├── fetcher.py           ← OTX + URLhaus + AbuseIPDB collectors
├── normalizer.py        ← Schema mapper + deduplicator
├── enricher.py          ← VirusTotal API enrichment
├── scorer.py            ← Severity scoring (1-10)
├── reporter.py          ← HTML + JSON report generator
├── database.py          ← SQLite persistence layer
├── config.yaml          ← API keys & settings (not committed)
├── requirements.txt
├── .gitignore
├── templates/
│   └── report.html      ← Jinja2 dark-theme report template
├── data/                ← SQLite DB (not committed)
├── reports/             ← Generated HTML/JSON reports
├── logs/                ← Application logs
└── .github/
    └── workflows/
        └── daily-run.yml ← GitHub Actions schedule
```

---

## GitHub Actions Automation

CTIA can run automatically every day at 07:00 UTC via GitHub Actions.

### Setup Steps

1. Push this repository to GitHub.
2. Navigate to **Settings → Secrets and variables → Actions**.
3. Add three secrets:

| Secret Name     | Value                       |
|-----------------|-----------------------------|
| `OTX_KEY`       | Your AlienVault OTX API key |
| `ABUSEIPDB_KEY` | Your AbuseIPDB API key      |
| `VT_KEY`        | Your VirusTotal API key     |

4. The workflow (`.github/workflows/daily-run.yml`) will:
   - Run the full pipeline at 07:00 UTC daily
   - Commit the generated report back to the `reports/` directory
   - Can also be triggered manually via **Actions → Run workflow**

---

## Sample Report

The generated HTML report (`reports/YYYY-MM-DD.html`) includes:

- Summary metric cards (High / Medium / Low / Total counts)
- Color-coded IOC table with VT ratios, countries, and tags
- Feed source breakdown
- Fully self-contained (inline CSS, no external dependencies)

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

*Built as a SOC analyst portfolio project demonstrating threat intelligence automation, API integration, and data pipeline design.*
