# SubZero ⚡

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python Version" />
  <img src="https://img.shields.io/badge/Framework-Flask_3.0-000000?style=for-the-badge&logo=flask&logoColor=white" alt="Flask" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License" />
  <img src="https://img.shields.io/badge/Platform-Windows_|_Linux_|_macOS_|_Docker-blue?style=for-the-badge" alt="Platform" />
  <img src="https://img.shields.io/badge/PRs-Welcome-brightgreen?style=for-the-badge" alt="PRs Welcome" />
  <img src="https://img.shields.io/badge/Contributor_Covenant-v2.1-orange?style=for-the-badge" alt="Code of Conduct" />
</p>

> **Enterprise-Grade OSINT Reconnaissance, 10-Resolver DNS Integrity, WAF/Origin IP Intelligence & Cloud Asset Auditor.**  
> **Open Source Community Platform**  
> **Version: 2.2.0 (High-Performance & Low-Spec PC Calibrated)**  
> 📖 **[CLI Commands Reference & Cheat Sheet](COMMANDS.md)**

---

## 👥 Community & Contributions

SubZero is an open-source cybersecurity project maintained by the community. We welcome contributions, bug fixes, engine integrations, and documentation improvements.

- 📖 Review our [Contributing Guidelines](CONTRIBUTING.md)
- 🏆 See our [Contributors Hall of Fame](CONTRIBUTORS.md)
- 🛡️ View our [Security Policy](SECURITY.md)

---

## 🗺️ Architecture & Flow Diagrams

SubZero is a modular, decoupled cybersecurity reconnaissance platform combining passive OSINT, active DNS discovery, evidence-based WAF/Origin correlation, and dynamic CIDR threat intelligence.

### 1. End-to-End Reconnaissance & Discovery Pipeline

```mermaid
flowchart TD
    Entry["Web UI Dashboard / REST API / Terminal CLI"] --> PreFlight["Optional AXFR Zone Transfer Audit"]
    Entry --> DiscoveryGrp

    subgraph DiscoveryGrp["Concurrent Asset Discovery"]
        OSINT["Passive OSINT (Subfinder, crt.sh, SSLMate, RapidDNS, HackerTarget, URLScan, etc.)"]
        Active["Active DNS Brute-Force (Wildcard Catch-All Guard)"]
        Permute["Permutations & Nested Sub-Zone Miner"]
    end

    DiscoveryGrp --> Normalize["Normalize, Deduplicate & Root-Scope Filter"]
    Normalize --> MultiDNS["10 Tier-1 Public DNS Resolvers (Live / Dead / Wildcard)"]
    MultiDNS --> IntelClassify["IP & CNAME Classification Engine"]
    IntelClassify --> EnrichGrp

    subgraph EnrichGrp["Automated Step 4 Intelligence Enrichment"]
        TLSSAN["TLS SAN Scraper (Ports 443 & 8443)"]
        OriginVerify["Origin Verifier (Host-Header WAF Bypass Test)"]
        PTRSweep["PTR Subnet Sweep (/24 Origin Neighbor Lookup)"]
        Shodan["Free Shodan InternetDB Lookup"]
    end

    EnrichGrp --> Audit["Live HTTP Service Prober & 74+ CNAME Takeover Auditor"]
    Audit --> Outputs["SQLite History Diff + 3D Topology Graph + CSV / JSON / Shodan / HTML Reports"]
```

### 2. Multi-Signal WAF Detection & IP Intelligence Correlation Flow

```mermaid
flowchart TD
    Target["Live Target Host & Resolved IP"] --> RedirectGuard{"Third-Party Redirect?"}
    RedirectGuard -- "Yes" --> InitialHop["Inspect Initial Hop Headers Only"]
    RedirectGuard -- "No" --> HttpInspect["Read 32KB Stream + Headers + Set-Cookie + Status"]

    InitialHop --> HttpWAF["detect_waf_from_http (30+ WAF/CDNs, 200 Challenges, Stacked Layers)"]
    HttpInspect --> HttpWAF

    Target --> CnameSig["Strict CNAME Suffix Match"]
    Target --> BucketDB["O(1) Bucketed CIDR Index (CDN_WAF_RANGES vs CLOUD_ORIGIN_RANGES)"]
    Target --> Cymru["Zero-Key Team Cymru DNS TXT (ASN, AS Org & ISO Country Flag)"]

    HttpWAF --> Correlate["CorrelationEngine Hierarchy: HTTP > CNAME > CIDR > ASN"]
    CnameSig --> Correlate
    BucketDB --> Correlate
    Cymru --> Correlate

    Correlate --> ConflictCheck{"CIDR vs ASN Mismatch?"}
    ConflictCheck -- "Yes" --> FlagConflict["Flag Conflicting Telemetry"]
    ConflictCheck -- "No" --> ClassifyOut{"Classification Output"}
    FlagConflict --> ClassifyOut

    ClassifyOut -- "Edge WAF / CDN" --> WAFResult["Confirm WAF (waf_provider, waf_confirmed, waf_layers, waf_confidence)"]
    ClassifyOut -- "Hosting / Compute" --> OriginResult["Mark Direct Origin Candidate (Triggers Origin Verify & PTR Sweep)"]
    ClassifyOut -- "Unlisted IP" --> UnknownResult["Unknown / Unclassified (Never Falsely Assumed Origin)"]
```

### 3. Server Startup Auto-Refresh & CIDR Change / Drop Protection

```mermaid
flowchart TD
    Boot["Server Startup Daemon Thread (app.py) or CLI (--update-intel)"] --> Cooldown{"Checked Within Startup Cooldown?"}
    Cooldown -- "Yes" --> SkipCheck["Skip Redundant Fetch & Log Cooldown Summary"]
    Cooldown -- "No / Forced" --> FetchGrp

    subgraph FetchGrp["Authoritative & BGP Feed Adapters"]
        Official["Vendor JSON/API Feeds (Cloudflare, AWS, GCP Global vs Regional, Fastly, BunnyCDN, OCI)"]
        Azure["Microsoft ServiceTags Dynamic Link Discovery (confirmation.aspx -> ServiceTags JSON)"]
        RIPE["RIPEstat BGP Sync (Dedicated WAF/VPS ASNs Merged with LKG Baseline)"]
    end

    FetchGrp --> Validate{"sanitize_and_deduplicate + validate_dataset_change"}
    Validate -- "Catastrophic Drop (>=50%) or Corrupted" --> Reject["Reject Update, Keep Last-Known-Good & Save Alert in last_diff"]
    Validate -- "Valid (Baseline Migration Allowed)" --> Diff["Compute Exact +Added / -Dropped CIDRs"]

    Diff --> Persist["Update Bucketed RAM Index + Save .runtime/intel_cache/dynamic_intelligence.json"]
    Persist --> HotReload["Hot-Reload Across Running Workers (mtime Check) & Print Changelog"]
```

---

## 🌟 Modules & Features

### 1. 🎯 Single Domain Reconnaissance (Passive + Active)
- **10 Fast Passive OSINT Sources (+ Opt-In Deep Engines)**: Subfinder, Subdomain Center, crt.sh, SSLMate CertSpotter, RapidDNS, HackerTarget, AlienVault OTX, URLScan.io, Anubis DB, and ThreatMiner ? plus opt-in `subfinder_all` and `OWASP Amass`.
- **High-Speed Active DNS Brute-Force**: Thread-safe DNS resolver with sequence-numbered live telemetry logs (`#0001` to `#5000`) and wildcard DNS auto-detection.
- **One-Click Export**: Save reports in **Executive HTML, CSV, TXT, and JSON**.

### 2. ⚡ Multi-Resolver DNS Integrity Engine
- Validates discovered assets across **10 Tier-1 Recursive Anycast Resolvers**:
  - `Cloudflare` (`1.1.1.1`, `1.0.0.1`)
  - `Google Public DNS` (`8.8.8.8`, `8.8.4.4`)
  - `OpenDNS / Cisco Umbrella` (`208.67.222.222`, `208.67.220.220`)
  - `Quad9` (`9.9.9.9`, `149.112.112.112`)
  - `AdGuard DNS` (`94.140.14.14`)
  - `Control D` (`76.76.2.0`)
  - `Level3 / Lumen` (`4.2.2.1`)
- **Definitive Dead Domain Proof**: A domain is marked `Dead` only when confirmed unreachable across all configured resolvers.
- **Targeted Resolver Selection**: Allows auditing resolution behavior through a specific provider (e.g. testing Cloudflare vs. Google).

### 3. 🧬 Subdomain Permutations & Mutations Engine
- Generates intelligent permutation candidates from seed subdomains using:
  - Prefix/suffix mutations (`api-dev`, `dev-api`, `api-test`, `admin-portal`).
  - Numeric sequence variations (`api1`, `api-01`, `dev2`).
  - Depth-level subdomain mutations (`dev.api.target.com`).
- Direct one-click import from Single Recon results into the Permutations engine.
- Concurrently resolves candidate subdomains with dead/alive filtering.

### 4. 🗂️ Multi-Domain Batch Queue Scanner
- Run continuous reconnaissance on up to 25 root domains concurrently.
- Real-time queue telemetry with aggregated subdomain totals.

### 5. 🔄 History & Attack Surface Diff Tracker
- SQLite-backed historical timeline of all reconnaissance scans.
- Calculates additions (newly emerged assets), removals (decommissioned subdomains), and common assets between any two dates.

### 6. 🛡️ DNS Asset Integrity & Dangling CNAME Auditor
- Offensive auditing against **74+ cloud & SaaS service signatures**: AWS S3, CloudFront, Elastic Beanstalk, GitHub Pages, Heroku, Microsoft Azure (Traffic Manager, App Service, Front Door), Shopify, Zendesk, Fastly, Pantheon, Surge.sh, Bitbucket, Ghost, Netlify, Vercel, Fly.io, Readme.io, WordPress.com, Webflow, and 50+ more.
- **Recursive Multi-Hop CNAME Chain Resolution**: Recursively traces nested CNAME chains (e.g. sub.target.com -> custom.cdn.net -> target.s3.amazonaws.com) with circular reference loop protection.
- **Orphaned NXDOMAIN Anomaly Detection**: Identifies dangling DNS records pointing to unmapped non-SaaS external targets.
- **HTTP Evidence Verification**: Confirms takeover vulnerability against active cloud error fingerprints (NoSuchBucket, 404 Not Found, Project Not Found).

### 7. ⚡ Authoritative DNS Zone Transfer (AXFR) Pre-Flight Auditor
- Audits authoritative nameservers for insecure open zone transfers prior to enumeration.
- Leaks complete zone record databases instantly if misconfigured.

### 8. 🌐 Live HTTP Prober, WAF Detector & IP Intelligence
- Decoupled on-demand HTTP/HTTPS status inspector capturing page `<title>`, server banners, redirect chains, and latency.
- **Multi-Layer WAF/CDN Detection (30+ Platforms)**: Inspects HTTP headers, `Set-Cookie` tokens, and `200`/`403`/`503` challenge pages alongside **53 cataloged cloud/WAF providers**.
- **Team Cymru ASN & Global GeoIP**: Zero-key DNS TXT lookup enriches unrecognized IPs with ASN, AS organization, and ISO country flags; startup daemon refreshes upstream feeds automatically.
- **Streaming RAM Cap (32KB)** accumulates streamed response previews safely while keeping memory footprint minimal.

### 9. 🕸️ Interactive 3D Attack Surface Graph
- Force-directed topological graph clustering subdomains into functional security categories: `api`, `dev`, `auth`, `web`, and `infra`.

---

## 📂 Systematic Project Structure

```text
subzero/
├── routes/                   # Modular Flask Blueprint routes
│   ├── scan.py               # Main dashboard, scan initiation, polling & cancel
│   ├── batch.py              # Multi-domain batch queue with SSE streaming
│   ├── advanced.py           # Permutations, nested subzones & Shodan InternetDB
│   ├── audit.py              # HTTP live prober, CNAME takeover & AXFR auditor
│   ├── history.py            # Historical timeline & attack surface diffs
│   ├── download.py           # Clean project ZIP bundle generator
│   ├── export.py             # CSV, JSON, TXT, and Executive HTML exports
│   └── graph.py              # 3D force-directed attack surface topology
├── services/                 # Centralized background services
│   ├── scan_engine.py        # Core scan orchestration & enrichment loop
│   ├── job_manager.py        # Centralized job store, TTL cache & GC daemon
│   ├── filter_service.py     # Live/dead classification & search filtering
│   └── batch_manager.py      # Concurrent multi-domain batch execution engine
├── enumerator/               # Core reconnaissance & intelligence modules
│   ├── intelligence/         # Dynamic WAF & Cloud intelligence engine
│   │   ├── updater.py        # Upstream JSON, ServiceTags & RIPEstat BGP synchronizer
│   │   ├── database.py       # O(1) prefix-bucketed CIDR index with disk hot-reload
│   │   ├── correlation.py    # Multi-signal HTTP/CNAME/CIDR/ASN correlation engine
│   │   ├── asn_rdap.py       # Zero-key Team Cymru DNS ASN & ISO country enrichment
│   │   ├── validation.py     # Catastrophic drop prevention & baseline migration guard
│   │   ├── registry.py       # Catalog of 53 cloud/WAF providers & signatures
│   │   ├── models.py         # Provider, provenance, evidence & classification models
│   │   ├── config.py         # Environment-based runtime intelligence configuration
│   │   └── data/             # Built-in Last-Known-Good baseline dataset
│   ├── active_scanner.py     # Multi-threaded active DNS wordlist brute-forcer
│   ├── axfr_auditor.py       # DNS Zone Transfer pre-flight auditor
│   ├── cli.py                # Terminal command-line interface & cyber wizard
│   ├── cname_auditor.py      # Dangling CNAME takeover vulnerability auditor
│   ├── dns_resolver.py       # Multi-resolver engine (Cloudflare, Google, Quad9...)
│   ├── history_store.py      # SQLite historical persistence & snapshot diffs
│   ├── http_prober.py        # Concurrent HTTP/HTTPS service inspector
│   ├── ip_intel.py           # Origin server vs. CDN/WAF classification
│   ├── nested_engine.py      # Multi-tenant recursive subdomain engine
│   ├── normalizer.py         # Subdomain regex hygiene & root domain filtering
│   ├── origin_verifier.py    # True Origin IP WAF bypass validation
│   ├── permutation_engine.py # Subdomain permutation & mutation generator
│   ├── providers.py          # OSINT source query workers & binary execution
│   ├── ptr_sweeper.py        # Reverse DNS PTR subnet sweeps
│   ├── request_utils.py      # Connection diagnostics, session pooling & retries
│   ├── shodan_exporter.py    # Shodan 1:1 schema & apex DNS infrastructure
│   ├── shodan_free.py        # 100% Free Shodan InternetDB harvester
│   ├── tls_scraper.py        # Direct TLS SAN certificate scraper (ports 443/8443)
│   └── wildcard_detector.py  # Wildcard catch-all baseline detector
├── intelligence/             # Compatibility package shim for enumerator.intelligence
├── static/                   # Web platform front-end assets
│   └── style.css             # Modern tactile monochrome UI stylesheet
├── templates/                # Server-rendered HTML templates
│   ├── index.html            # Main web dashboard interface
│   └── report_template.html  # Exportable executive HTML report template
├── wordlists/                # Curated SecLists DNS brute-force dictionaries
│   ├── subdomains_5000.txt   # Top 5,000 SecLists prefixes (recommended)
│   ├── subdomains_10000.txt  # Extended 10,000 SecLists prefixes
│   └── subdomains_20000.txt  # Deep 20,000 brute-force dictionary
├── tests/                    # 174 automated unit tests across 15 test modules (+ conftest.py)
├── .github/                  # GitHub Actions CI matrix & issue/PR templates
├── .agents/                  # Agent operational skill runbook
├── app.py                    # Flask Web application & Blueprint coordinator
├── cli.py                    # CLI runner entrypoint
├── COMMANDS.md               # Complete CLI commands guide & cheat sheet
├── subzero.bat               # Windows CLI launcher (modular & auto-bootstrap)
├── subzero                   # Linux / macOS CLI executable launcher
├── run.bat                   # Windows Web UI server launcher
├── run.sh                    # Linux / macOS Web UI server launcher
├── install_tools.py          # Cross-platform installer for external binaries
├── pyproject.toml            # Standard packaging, metadata & scripts config
├── requirements.txt          # Python runtime dependencies
├── Dockerfile                # Production container definition
└── docker-compose.yml        # Docker Compose deployment stack
```

---

## ⚡ Low-Spec Hardware & Performance Calibration
- **Zero GPU Overhead**: Replaced heavy Gaussian blur filters and infinite geometry morphing loops with hardware-accelerated static CSS radial gradients. Idle GPU consumption is **0% – 1%**.
- **Bounded Thread Pools**: Concurrency capped at 15–30 threads to prevent socket exhaustion and packet loss on consumer Wi-Fi routers.
- **Memory Capping**: Response streaming capped at 32KB to ensure RAM usage remains strictly below 60MB.
- **Log Buffer Optimization**: Constant-time slice pruning prevents array reallocation lag on 10,000+ log events.

---

## 🚀 Quick Start (Installation & Execution)

### Option 1: On Windows (Automated Launcher)
Simply double-click `run.bat` or run:
```cmd
run.bat
```
*Detects Python or `uv`, verifies dependencies, and opens the application at `http://127.0.0.1:5000`.*

---

### Option 2: On Linux / macOS
```bash
chmod +x run.sh bootstrap.sh
./run.sh
```

---

### Option 3: Docker / Docker Compose
Run the entire platform in an isolated container:
```bash
docker compose up -d
```
Access the dashboard at `http://localhost:5000`.

---

### Option 4: Manual Python Installation
```bash
# 1. Clone the repository
git clone https://github.com/gulamkhan07/SubZero_Pro.git
cd SubZero_Pro

# 2. Install dependencies
pip install -r requirements.txt

# 3. Download external binaries & wordlists (Optional)
python install_tools.py

# 4. Start the server
python app.py
```
Open your browser at:
👉 **`http://127.0.0.1:5000`**

---

## 💻 Terminal CLI Interface (For Cybersecurity Professionals)

> 📖 **Full Commands & Cheat Sheet Guide**: See [COMMANDS.md](COMMANDS.md) for step-by-step examples, bug bounty workflows, and tool exclusion tips.

SubZero includes a dedicated, high-speed command-line interface designed for penetration testers, bug bounty hunters, and red teamers. It supports clean stdout piping (`-silent`), active DNS wordlist brute-forcing, multi-resolver validation, CNAME takeover audits, live HTTP probing, and JSON/CSV/TXT file exports.

### Quick Launchers

- **Windows**: `subzero.bat -d example.com -silent`
- **Linux / macOS**: `./subzero -d example.com -silent`
- **Universal Python**: `python cli.py -d example.com -silent`

### Security Pipeline Examples

```bash
# 1. Silent enumeration piped directly into httpx and nuclei:
subzero -d target.com -silent | httpx -silent -title -tech-detect -status-code

# 2. Active DNS brute-force with 5,000-word wordlist, multi-resolver check, and plaintext export:
subzero -d target.com -a -w 5000 -r --only-resolved -o live_subdomains.txt

# 3. Target list scan with CNAME takeover auditing and IP intelligence:
subzero -dL domains.txt -all --cname --ip-intel -oCSV attack_surface.csv

# 4. Pipeline stdin input (pipe targets directly):
cat roots.txt | subzero -silent | httpx -silent | nuclei -t cves/

# 5. Pre-flight connectivity & intelligence refresh:
subzero --check-network
subzero --intel-status
subzero --update-intel
```

### CLI Command Flags & Options

| Flag | Description |
| :--- | :--- |
| `-d, --domain <domain>` | Target root domain to enumerate (e.g. `example.com`) |
| `-dL, -l, --list <file>` | Path to file containing target domains (one per line) |
| `-s, --sources <s1,s2>` | Comma-separated list of passive sources to query (defaults to all fast passive tools) |
| `-x, --exclude <tools>` | Exclude/remove specific tools by name (e.g. `-x subfinder,urlscan`) |
| `--no-<tool>` | Directly skip any individual tool (e.g. `--no-subfinder`, `--no-urlscan`, `--no-crtsh`) |
| `--amass` | Explicitly enable OWASP Amass (kept separate by default) |
| `-all, --deep` | Enable deep, slow passive sources (`subfinder_all`, `amass`) |
| `-ls, --list-sources` | Display table of all reconnaissance sources and installation status |
| `-a, --active` | Enable high-speed active DNS wordlist brute-forcing |
| `-w, --wordlist <size>` | Wordlist size (`100`, `1000`, `5000`, `20000`) or custom wordlist file |
| `-t, --threads <int>` | Concurrency for active DNS scanning (default: `500`) |
| `--rate <int>` | Active DNS max QPS rate limit (default: `150`) |
| `--permute` | Mutate discovered subdomains with permutation engine |
| `--nested` | Discover multi-tenant & nested sub-zones |
| `-r, --resolve` | Resolve discovered subdomains across Tier-1 public multi-resolvers |
| `--resolver <name>` | Specific resolver (`cloudflare`, `google`, `quad9`, `opendns`, `all`) |
| `--only-resolved` | Filter output to strictly live/resolved subdomains |
| `--axfr` | Audit authoritative nameservers for open DNS Zone Transfers (AXFR) |
| `--cname` | Audit for dangling CNAME records (subdomain takeover) |
| `--probe` | Probe HTTP/HTTPS status, title, banners, and multi-layer WAF signatures |
| `--probe-rate <int>` | Max HTTP probe QPS with micro-jitter (default: `15`) |
| `--ip-intel` | Classify IPs as Direct Origin vs WAF/CDN with ASN & GeoIP |
| `--tls-san` | Scrape TLS SAN certificates across resolved live IPs (ports 443/8443) |
| `--wildcard` | Detect wildcard catch-all DNS and suppress false positives |
| `--verify-origin` | Verify candidate Origin IPs via `Host` header WAF bypass probes |
| `--ptr-sweep` | Run `/24` Reverse DNS (PTR) sweep around candidate Origin IPs |
| `--no-shodan-free` | Disable automatic free Shodan InternetDB IP enrichment |
| `-o, --output <file>` | Plaintext output file path (one subdomain per line) |
| `-oJ, --json <file>` | Structured JSON report output file path |
| `-oCSV, --csv <file>` | CSV report output file path |
| `--shodan-json <file>` | Export 1:1 Shodan Domain API JSON format |
| `-silent, -q, --quiet` | Clean stdout output (pure subdomains, 100% pipe-friendly) |
| `-v, --verbose` | Enable verbose diagnostic logging and timings |
| `--check-network` | Test internet connectivity and DNS resolution reachability |
| `--intel-status` | Show cataloged providers, indexed subnets, and last CIDR diffs |
| `--update-intel` | Refresh official & BGP IP range feeds and show `+added/-dropped` CIDRs |
| `--no-color` | Disable ANSI terminal color codes |

---

## 📡 REST API Reference

| Method | Endpoint | Description | Sample Payload / Query |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/info` | Service metadata & version check | `None` |
| `POST` | `/api/scan` | Initiate single domain reconnaissance scan | `{"domain": "example.com", "active_dns": true, "dns_resolver": "all"}` |
| `GET` | `/api/scan/<job_id>` | Poll scan progress & telemetry logs | `?since=0` |
| `POST` | `/api/scan/<job_id>/cancel` | Cancel active scan job | `None` |
| `POST` | `/api/permutations/generate` | Generate mutation candidate subdomains | `{"domain": "example.com", "seeds": ["api", "dev"], "limit": 300}` |
| `POST` | `/api/permutations/scan` | Generate and actively resolve mutations | `{"domain": "example.com", "seeds": ["api"], "dns_resolver": "all"}` |
| `POST` | `/api/nested/subzones` | Extract multi-tenant sub-zones & patterns | `{"domain": "example.com", "hosts": ["v1.api.example.com"]}` |
| `POST` | `/api/nested/scan` | Recursively scan nested sub-zones | `{"domain": "example.com", "hosts": ["v1.api.example.com"]}` |
| `POST` | `/api/shodan/free` | Harvest free Shodan InternetDB intel for IPs | `{"domain": "example.com", "ips": ["1.2.3.4"]}` |
| `POST` | `/api/batch/start` | Queue multi-domain batch scan | `{"domains": ["target1.com", "target2.com"]}` |
| `GET` | `/api/batch/<batch_id>` | Poll batch queue status | `None` |
| `GET` | `/api/batch/<batch_id>/subdomains` | Stream / retrieve aggregated batch subdomains | `?job=<id>` |
| `POST` | `/api/batch/live-check` | Run DNS or HTTP live check on batch targets | `{"hosts": ["api.example.com"], "mode": "http"}` |
| `POST` | `/api/probe` | Inspect HTTP status, headers, cookies & WAF layers | `{"hosts": ["api.example.com", "app.example.com"]}` |
| `POST` | `/api/audit/cname` | Audit CNAME records for dangling takeovers | `{"hosts": ["s3.example.com"]}` |
| `POST` | `/api/audit/axfr` | Audit authoritative NS for open AXFR zone transfer | `{"domain": "example.com"}` |
| `POST` | `/api/graph/data` | Build interactive 3D topology graph JSON | `{"domain": "example.com", "results": [...]}` |
| `GET` | `/api/history` | Retrieve previous scan summaries (`/<domain>` supported) | `?limit=50` |
| `GET` | `/api/history/diff` | Compare two historical scan snapshots | `?old=<id1>&new=<id2>` |
| `GET` | `/api/results.txt`, `.csv`, `.json`, `.html` | Filtered scan report exports (`ips.txt`, `shodan.json`) | `?job=<id>&status=all` |
| `GET` | `/api/shodan/domain`, `/dns/domain/<domain>` | 1:1 Shodan Domain API schema endpoint | `?job=<id>` |
| `GET` | `/api/download/zip` | Download clean project source ZIP archive | `None` |

---

## 🧪 Testing

SubZero includes a comprehensive **174-test automated unit test suite** covering all engines, providers, resolvers, and blueprints:
```bash
# Standard Python unittest (zero extra dependencies):
python -m unittest discover -s tests -p "test_*.py"

# Or with pytest:
pytest tests/ -v
```
All 174 tests validate provider error handling, multi-resolver logic, dynamic intelligence drop protection, and candidate generation rules.

---

---

## 🤝 Contributing & Community

We warmly welcome contributions from bug bounty hunters, security researchers, and software engineers!

- 📖 **Contribution Guidelines**: Please read [CONTRIBUTING.md](CONTRIBUTING.md) before submitting code.
- 📜 **Code of Conduct**: Review our community standards in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- 🛡️ **Security Inquiries**: To report vulnerabilities responsibly, see [SECURITY.md](SECURITY.md).
- 🏆 **Hall of Fame**: Check out our project contributors in [CONTRIBUTORS.md](CONTRIBUTORS.md).

---

## ⚖️ Legal & Ethical Use Disclaimer

> [!WARNING]
> **SubZero is designed for educational, defensive security auditing, and authorized penetration testing purposes only.**  
> Usage of SubZero for scanning targets without prior mutual consent is strictly illegal. The developers and contributors assume no liability and are not responsible for any misuse, damage, or legal consequences caused by this program. Always obtain proper authorization before assessing external infrastructure.

---

## 📄 License
This project is open-source software licensed under the **[MIT License](LICENSE)**.  
Copyright (c) 2026 **SubZero Contributors**. All rights reserved.

