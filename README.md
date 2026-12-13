# 🛡️ Phishing URL Detector

**Modular, multi-vector threat intelligence pipeline that scores URLs for phishing risk — built for SOC automation and analyst triage.**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Security](https://img.shields.io/badge/Domain-Cybersecurity%20%2F%20SOC-red)

---

## 📋 Overview

The **Phishing URL Detector** is a command-line security tool that decomposes any URL into **six independent risk vectors**, scores each in parallel, and fuses the results into a single **0–100 risk score** with a SOC-actionable verdict. It ships with a self-contained, CSP-hardened HTML dashboard designed for analyst handoff, ticketing systems, and incident reports.

Unlike single-signal checkers, this tool correlates **passive infrastructure intelligence** (WHOIS age, SSL certificate posture, raw-IP hosting) with **linguistic & Unicode signals** (typosquatting similarity, UTS #46 punycode/IDN homograph detection, phishing keyword density) and **crowdsourced reputation** (VirusTotal v3) — the same layered triage model used in production SOC environments.

---

## ⚙️ Key SOC Automation Features

| Feature | Description |
|---|---|
| **Parallel analysis engine** | Six analyzers fan out via `ThreadPoolExecutor` — total scan latency ≈ slowest single vector, not the sum. |
| **Defanged IOC & IDN normalization** | Automatically refangs analyst-pasted IOCs (`hxxps://paypa1[.]com`), normalizes WHATWG backslash differentials, and decodes UTS #46 punycode (`xn--`) and mixed-script homographs. |
| **Graceful weight re-normalization** | If VirusTotal (or any analyzer) is skipped or unavailable, its weight is **automatically re-normalized** across active vectors so the 0–100 scale remains calibrated. |
| **SSRF & safe-write protections** | Blocks DNS resolution to loopback, link-local, and RFC1918 private IPs before opening sockets; refuses symlink overwrites and enforces strict `.html` output paths. |
| **Batch scanning** | `--file urls.txt` scans a list of URLs through the identical pipeline — built for mail-gateway quarantine review and threat-hunt workflows. |
| **Analyst-ready HTML dashboard** | Self-contained dark-mode report with strict Content Security Policy (CSP), HTML/Unicode escaping, conic-gradient risk gauge, executive summary, and expandable raw JSON evidence. |
| **Machine-readable output** | `--json` flag emits the full structured result for SIEM ingestion or SOAR playbooks. |

---

## 🏗️ Architecture

```mermaid
flowchart TD
    A["CLI Entry Point<br/>phish_detector/__main__.py"] --> B["URL Normalizer<br/>refanging · WHATWG · UTS #46 IDN · offline TLD"]
    B --> C{"ThreadPoolExecutor<br/>parallel fan-out"}

    C --> D1["SSL Analyzer<br/>w = 0.20 · SSRF-guarded"]
    C --> D2["WHOIS Domain-Age Analyzer<br/>w = 0.20 · thread-bounded"]
    C --> D3["Typosquat Analyzer<br/>w = 0.20 · Levenshtein + confusables"]
    C --> D4["IP-Host Analyzer<br/>w = 0.15 · IPv4/v6/hex/octal"]
    C --> D5["Keyword Analyzer<br/>w = 0.15 · tiered tokens"]
    C --> D6["VirusTotal v3 Analyzer<br/>w = 0.10 · optional"]

    D1 --> E["Standardized JSON Envelopes<br/>score · weight · findings · evidence"]
    D2 --> E
    D3 --> E
    D4 --> E
    D5 --> E
    D6 --> E

    E --> F["Orchestrator & Score Normalizer<br/>weighted sum + active-weight re-normalization"]
    F --> G1["HTML Reporter<br/>SOC dashboard · CSP & XSS-escaped"]
    F --> G2["JSON / Console Output<br/>SIEM / SOAR ingestion"]
```

**Design principles:** Every analyzer inherits a shared result contract (`analyzers/common.py`) and runs completely statelessly with strict socket/thread timeouts and offline public-suffix extraction (`tldextract`), ensuring malformed or unresponsive phishing hosts never hang the pipeline.

---

## 🚀 Setup

### 1. Clone & create a virtual environment

```bash
git clone https://github.com/SethCHishakwe/phishing-url-detector.git
cd phishing-url-detector

python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. (Optional) Configure VirusTotal

```bash
cp .env.example .env
```

```ini
# .env
VT_API_KEY=your_virustotal_api_key_here
```

> **Note:** The tool runs fully without a VT key — the reputation vector is skipped and its weight is redistributed across the five active analyzers. Add a key to enable crowdsourced reputation checks.

---

## 💻 Usage

### Single URL scan (HTML dashboard report)

```bash
PYTHONPATH=src python3 -m phish_detector \
    --url "hxxps://paypa1[.]com/login" \
    --output report.html
```

### Machine-readable output (SIEM / SOAR ingestion)

```bash
PYTHONPATH=src python3 -m phish_detector \
    --url "https://suspicious-domain.tld/verify" \
    --json
```

### Batch scan from file

```bash
PYTHONPATH=src python3 -m phish_detector \
    --file urls.txt \
    --output batch_report.html --force
```

```text
# urls.txt
hxxps://paypa1[.]com/login
http://0x7f000001/account-update
https://github.com
```

### CLI Options

```
--url <URL>        Scan a single target URL (supports defanged IOCs)
--file <PATH>      Batch-scan URLs from a newline-delimited file
--output <PATH>    Write the self-contained HTML dashboard report (.html/.htm)
--force            Overwrite an existing output file safely
--json             Emit raw JSON to stdout
```

---

## 🧮 Risk-Scoring Methodology

### Verdict bands

| Total Score | Verdict | SOC Action |
|---|---|---|
| **0 – 29** | 🟢 Safe | No action; allow. |
| **30 – 64** | 🟡 Suspicious | Flag for manual review; correlate with mail-gateway or proxy logs. |
| **65 – 100** | 🔴 High-Risk Phishing | Block/quarantine; open incident ticket with full evidence bundle. |

### Vector weights & threat logic

| Vector | Weight | Threat rationale |
|---|---|---|
| **SSL certificate posture** | 0.20 | Invalid, expired, self-signed, or hostname-mismatched certificates are strong misuse indicators; short-lived certificates suggest throwaway infrastructure. |
| **Domain age (WHOIS)** | 0.20 | Phishing campaigns heavily rely on newly registered domains. Domains `< 30` days old carry high risk; `< 90` days carry medium risk. |
| **Typosquatting similarity** | 0.20 | Levenshtein edit distance against top-targeted brands, Unicode/Cyrillic confusable normalization, mixed-script detection, and brand-in-subdomain or abused-TLD checks (`.xyz`, `.top`, `.zip`). |
| **Raw IP address usage** | 0.15 | Legitimate services rarely host login portals on bare IP literals. Detects IPv4, IPv6, hex (`0x7f000001`), octal, and integer-encoded hosts. |
| **Phishing keywords** | 0.15 | Tiered credential-harvesting and urgency tokens (*verify, seed-phrase, suspend, update-billing*) combined with excessive subdomain depth. |
| **VirusTotal reputation** | 0.10 | Crowdsourced verdicts across 70+ engines. Capped at 0.10 because zero-hour phishing infrastructure often has **zero detections** — a clean VT result never whitewashes suspicious heuristics. |

### Missing-vector re-normalization

If an analyzer is skipped (e.g., no `VT_API_KEY`) or encounters a network error, its weight is redistributed proportionally across the active vectors so the final score remains a true 0–100 weighted sum:

```
effective_weight_i = weight_i / Σ(active weights)

Example (no VT key):
  active weights = 0.20 + 0.20 + 0.20 + 0.15 + 0.15 = 0.90
  SSL effective weight  = 0.20 / 0.90 ≈ 0.222
  Keyword eff. weight   = 0.15 / 0.90 ≈ 0.167
  ...
  final_score = Σ (vector_score_i × effective_weight_i)   ∈ [0, 100]
```

---

## 📸 Dashboard Preview

![SOC Dashboard](docs/dashboard_preview.png)

---

## 🗺️ Future Roadmap

- [ ] **Passive-only mode (`--passive`)** — skip direct TLS/WHOIS socket connections when triaging live attacker infrastructure without tipping off threat actors.
- [ ] **Shared-hosting / PaaS domain handling** — distinguish multi-tenant hosting suffixes (`*.pages.dev`, `*.github.io`, `*.web.app`) so platform registration age does not mask newly deployed phishing pages.
- [ ] **Headless browser screenshot capture** — render target pages inside an isolated headless Chromium container to attach visual evidence to incident reports.
- [ ] **Automated pytest suite** — mocked I/O regression tests for each analyzer and parser edge case.

---

## 📁 Repository Structure

```
phishing-url-detector/
├── docs/
│   └── dashboard_preview.png    # SOC HTML report screenshot
├── src/
│   └── phish_detector/
│       ├── __init__.py
│       ├── __main__.py          # CLI entry point & safe file writer
│       ├── orchestrator.py      # ThreadPoolExecutor fan-out & score normalizer
│       ├── analyzers/
│       │   ├── __init__.py
│       │   ├── common.py        # IOC refanger, UTS #46 IDN, offline TLD, result builder
│       │   ├── ssl_analyzer.py
│       │   ├── whois_analyzer.py
│       │   ├── typosquat_analyzer.py
│       │   ├── ip_host_analyzer.py
│       │   ├── keyword_analyzer.py
│       │   └── virustotal_analyzer.py
│       └── reporting/
│           ├── __init__.py
│           └── html_reporter.py # Self-contained CSP-hardened SOC dashboard
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

---

## ⚠️ Operational Security & Disclaimer

* **Active Probing Notice:** By default, the SSL and WHOIS analyzers perform live DNS, TLS handshake, and port-43 queries against the target domain. When investigating active threat-actor infrastructure, route traffic through an isolated analysis VM or VPN.
* **Authorized Use Only:** This tool is built for defensive security analysis, education, and authorized testing. Ensure compliance with the VirusTotal API Terms of Service and applicable laws before scanning third-party infrastructure.

---

## 📜 License

MIT License — see [LICENSE](LICENSE).
