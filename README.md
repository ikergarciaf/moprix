# moprix

<p align="center">
  <img src="docs/logo.svg" alt="moprix — authorized network reconnaissance" width="760">
</p>

<p align="center">
  <a href="https://github.com/ikergarciaf/moprix/actions/workflows/ci.yml"><img src="https://github.com/ikergarciaf/moprix/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/License-MIT-22c55e" alt="MIT License">
  <img src="https://img.shields.io/badge/Reports-PDF%20%7C%20HTML-0f766e" alt="PDF and HTML reports">
</p>

**English** · [Español](README.es.md) · [User guide](docs/USER_GUIDE.md) · [Guía de uso](docs/GUIA_USUARIO.md) · [Release process](docs/RELEASING.md)

moprix is a lightweight command-line toolkit for the initial reconnaissance stage of an **authorized** security assessment. It helps map exposed TCP services, inspect web security headers, identify response-based technology clues, review TLS certificates and optionally discover subdomains.

It is built in Python. Network reconnaissance uses the standard library; ReportLab is installed as a runtime dependency to generate PDF deliverables.

> [!IMPORTANT]
> Use moprix only against systems you own or have explicit permission to assess. The CLI does not verify authorization or enforce scope; the operator is responsible for obtaining permission and respecting the agreed scope.

## At a glance

| Capability | What it does |
|---|---|
| TCP discovery | TCP connect scan across every unique resolved IP, service labels and conservative banner collection; UDP is not scanned |
| IPv4 / IPv6 | Resolves hostnames and scans IPv4 or IPv6 targets |
| HTTP assessment | Reviews security headers and explains missing or weak directives |
| Web configuration | Checks cookie attributes, CORS behaviour and HTTP methods advertised by OPTIONS |
| Web surface discovery | Bounded same-origin crawler with robots.txt support, forms (not submitted), links and observed resources |
| Technology hints | Uses observable response headers and a bounded HTML sample |
| TLS inspection | Reads certificate metadata, trust status and negotiated protocol/cipher |
| DNS discovery | Optional wordlist-based subdomain discovery with basic wildcard filtering |
| Scan comparison | Compare JSON reports, account for TCP scan coverage and flag scope differences |
| Reusable profiles | Load validated JSON scan profiles and override selected settings from the CLI |
| Finding confidence | Separate evidence confidence from severity and mark findings for manual validation |
| Asset inventory | Export hosts, IPs and TCP services to JSON or CSV from a saved report |
| Reporting | Professional PDF, standalone HTML, JSON and Markdown reports |

The terminal starts with a prioritised summary of findings and successful checks, followed by module-level evidence and phase timing. Standalone HTML reports include an executive summary and a severity-ordered findings table; PDF reports provide executive, technical and full modes. Findings include evidence confidence and require manual validation; confidence describes how directly a condition was observed, not whether it is exploitable. JSON output remains suitable for automation. Severity is a prioritisation aid, not proof of exploitability.

moprix is an initial reconnaissance tool — **not** an exploit framework, vulnerability scanner, or replacement for Nmap.

## Installation

Choose the recommended route for your operating system. You do not need to clone the repository to use a published release.

### Windows — easiest option

1. Open [GitHub Releases](https://github.com/ikergarciaf/moprix/releases/latest).
2. Download `moprix.exe` and `moprix.exe.sha256`.
3. Keep both files in the same folder.
4. Open PowerShell in that folder and verify the executable before running it:

```powershell
$expected = (Get-Content .\moprix.exe.sha256 -Raw).Trim().Split()[0]
$actual = (Get-FileHash .\moprix.exe -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA-256 verification failed. Do not run the file." }
.\moprix.exe --version
.\moprix.exe
```

The standalone build targets Windows x64 and is not digitally signed. Windows may show a warning; verify the checksum and follow your organisation's security policies. Python and Git are not required to run this executable.

### Kali Linux / Debian — recommended installation

Open a terminal and run:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv pipx
pipx ensurepath
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

If the `moprix` command is not available immediately, close and reopen the terminal. Then start the menu:

```bash
moprix
```

For a first run, choose **Quick scan** and enter only a domain, IP address or URL you are authorised to assess.

### Install from source (advanced users)

### Recommended stable installation (pipx)

For a reproducible installation, use a published release tag instead of installing the moving `main` branch. The current release is `v0.15.1`:

```bash
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

When a newer release is published, replace the tag with that version. To upgrade an existing pipx installation to a specific release, reinstall it with the new tag:

```bash
pipx uninstall moprix
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

### Windows (PowerShell)

```powershell
git clone https://github.com/ikergarciaf/moprix.git
cd moprix
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
moprix --help
```

If PowerShell blocks activation, allow it only for the current process:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### Standalone Windows executable

For each published version, download `moprix.exe` and `moprix.exe.sha256` from [GitHub Releases](https://github.com/ikergarciaf/moprix/releases). Verify the SHA-256 by comparing `(Get-FileHash moprix.exe -Algorithm SHA256).Hash` with the contents of `moprix.exe.sha256` before running it. The standalone build targets Windows x64 and is not digitally signed; follow your organisation's execution policies.

### Linux / macOS

```bash
git clone https://github.com/ikergarciaf/moprix.git
cd moprix
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
moprix --help
```

### Kali Linux / Debian with pipx

```bash
sudo apt update
sudo apt install -y git python3 python3-venv pipx
pipx ensurepath
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

If the `moprix` command is not found immediately after `pipx ensurepath`, close and reopen the terminal, then run `moprix --help`.

### Other Linux / macOS distributions with pipx

Install Python 3, Git and pipx using your distribution's package manager, then run:

```bash
pipx ensurepath
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

## Usage

moprix provides three ways to work, depending on how much control you need.

### 1. Direct mode — fastest start

Pass a domain, IP address or URL. moprix automatically selects the quick profile:

```bash
moprix example.com
moprix 192.0.2.10
moprix https://example.com:8443
```

The quick profile checks common TCP ports on every unique IP address returned by DNS (TCP connect only; UDP is not scanned), audits HTTP headers and gathers technology hints when it identifies a web endpoint. It inspects TLS on recognized TLS ports. Subdomain enumeration is not included by default.

### 2. Interactive mode

Run the command without arguments in a terminal:

```bash
moprix
```

The menu keeps things simple: choose a quick scan (recommended for a first look) or a standard full scan, enter the target and optionally choose where to save the report. Specialist modules remain available as CLI commands when you need more control. Only scan systems you own or are explicitly authorised to assess.

### 3. Advanced commands

Use a focused command when you want to run one module or control its options:

```bash
# TCP scan
moprix ports example.com

# Select ports and save JSON
moprix ports example.com -p 22,80,443,8000-8100 -o ports.json

# HTTP headers and technology hints
moprix headers https://example.com

# Cookies, CORS and HTTP methods
moprix web https://example.com

# Bounded web surface discovery
moprix crawl https://example.com

# Configure crawler limits
moprix crawl https://example.com --max-pages 50 --max-depth 3 --max-requests 60 --delay 1.5

# TLS inspection on a custom port
moprix tls example.com --port 8443

# Optional DNS subdomain discovery
moprix subdomains example.com

# Standard full scan (subdomains remain opt-in)
moprix all example.com

# Deep profile: ports 1-1024 plus common ports and a bounded web crawl
moprix all example.com --profile deep -o deep-report.pdf
moprix inventory assessment.json -o inventory.csv

# Separate PDF deliverables for management and technical teams
moprix all example.com --report-mode executive -o executive.pdf
moprix all example.com --report-mode technical -o technical.pdf

# Include subdomains and export a PDF report
moprix all example.com --include-subdomains -o report.pdf
```

### Useful options

| Option | Description |
|---|---|
| `-o FILE` | Save a `.pdf`, `.html`, `.json` or `.md` report |
| `--json` | Print machine-readable JSON to stdout |
| `-p PORTS` | Select ports, e.g. `22,80,443,8000-8100` |
| `--threads N` | Set worker count |
| `--profile standard/deep` | Standard or deep `all` profile; deep expands port coverage and runs a bounded crawler |
| `--report-mode executive/technical/full` | Choose PDF content; full is the default |
| `--crawl-timeout SECONDS` | Per-request HTTP timeout for the deep profile (default 5 s) |
| `--timeout SECONDS` | TCP connection timeout; HTTP timeout for `crawl` |
| `--max-pages N` | Maximum crawler pages (1–500; default 30) |
| `--max-depth N` | Maximum crawler link depth (0–10; default 2) |
| `--max-requests N` | Crawler request budget including robots/sitemaps (1–1000; default 40) |
| `--delay SECONDS` | Minimum crawler request interval (0.5–60; default 1) |
| `--no-banner` | Skip banner collection |
| `-q` | Suppress banner and status messages |
| `--no-color` | Disable terminal colors |
| `--insecure` | Disable TLS verification for HTTP requests (controlled testing only) |

Exit codes: `0` success, `1` module failure, `2` invalid usage, `130` interrupted.

## Reports

Render any format again from a saved JSON assessment without repeating the scan: `moprix report assessment.json -o report.pdf` (also supports `.html`, `.md` and `.json`). Reports are generated in Spanish by default; add `--language en` for English or `--language es` to select Spanish explicitly. Use `--report-mode executive`, `technical` or `full` to select PDF content.

You can also select the language during a scan: `moprix all example.com --language en -o report.pdf`. JSON keeps the original data and evidence unchanged for automation compatibility.


The PDF report is the recommended deliverable for sharing: it includes an executive summary, severity counts, findings with evidence and remediation guidance, successful checks, technical observations and limitations. HTML remains available for local browser review; JSON and Markdown support automation and further analysis. Results are reconnaissance observations and should be manually validated. moprix is not anonymous: it identifies itself with its User-Agent, and the target server can log the source IP and requests.

### Asset inventory

Create a normalised inventory from a saved JSON report: moprix inventory assessment.json -o inventory.csv (or inventory.json). It includes the target, discovered subdomains, resolved IP addresses and observed TCP services. It does not imply that discovered subdomains were port-scanned. CSV cells are neutralised against spreadsheet formula injection.

### Scheduled monitoring

The included wrappers turn the existing JSON assessment and comparison features into a simple recurring DNS/TLS and exposure-change workflow. Each run stores a timestamped JSON assessment, compares it with the previous baseline and writes a PDF change report. The first run creates the baseline and does not produce a comparison.

Linux / macOS:

```bash
bash scripts/moprix-monitor.sh example.com ./moprix-monitor/example-com 80,443,8080
```

For a weekday run at 08:00, add an entry to `crontab -e` (replace the paths with absolute paths):

```cron
0 8 * * 1-5 /bin/bash /absolute/path/moprix/scripts/moprix-monitor.sh example.com /absolute/path/moprix-monitor/example-com
```

Windows PowerShell:

```powershell
.\scripts\moprix-monitor.ps1 -Target example.com -OutputDirectory C:\moprix-monitor\example-com
```

Create a Windows Task Scheduler task that runs `powershell.exe` with arguments similar to:

```text
-NoProfile -File "C:\moprix\scripts\moprix-monitor.ps1" -Target "example.com" -OutputDirectory "C:\moprix-monitor\example-com"
```

You can pass a comma-separated TCP port list as the third Bash argument or with `-Ports` in PowerShell to include non-standard ports (for example, `80,443,8080`). The wrappers explicitly enable wordlist-based subdomain discovery so DNS changes can be compared. This sends DNS queries for the bundled wordlist; use it only when the root domain and discovered subdomains are covered by written authorisation. They run the standard profile, so TCP coverage remains limited to moprix's common-port set. Keep the output directory private because reports can contain infrastructure details. A detected difference is an observation to review, not automatically a vulnerability.

### Compare two assessments

Save the original assessments as JSON (`-o before.json` and `-o after.json`) and compare them with `moprix compare before.json after.json`. Add `-o changes.pdf` to generate a report. An observed difference is not automatically a vulnerability.

## Interpretation and safety limits

- moprix uses TCP connect scanning; it is not a SYN scanner.
- Active plaintext HTTP probes are restricted to common HTTP ports. TLS endpoints are inspected using TLS-aware clients.
- Banners and technology signatures are clues, not proof. They can be hidden, incomplete or spoofed.
- Header grades are indicative; they are not a complete security rating.
- TLS output reports the negotiated protocol, not every protocol version the server may support.
- Subdomain discovery sends DNS queries for each wordlist entry and is opt-in in the standard full scan.
- Header and fingerprint checks do not follow redirects. The `web` command sends one GET request (with a harmless test Origin) and one OPTIONS request. It does not follow redirects, submit forms or modify application data.
- The `crawl` command follows only discovered same-origin links, uses sequential requests, respects `robots.txt` when it is available, does not follow redirects or submit forms, and enforces page, depth, request, response-size and delay limits. It records linked assets but does not fetch them. It does not brute-force paths.
- The crawler records form field names only; it does not collect submitted values or password/hidden fields.
- CORS observations are indicators and require manual validation against the application's intended origin policy. An advertised HTTP method is not automatically a vulnerability.
- moprix does not execute exploits, perform credential attacks, validate CVEs or run intrusive vulnerability checks.

See the [architecture and design notes](docs/ARCHITECTURE.md) · [arquitectura en español](docs/ARQUITECTURA.md) for module boundaries, implementation decisions and known limitations.

## Try it locally without public targets

You can start a deliberately vulnerable Docker target bound to your own machine and exercise moprix without scanning a public website. Follow the [local demo lab guide](docs/demo-lab/README.md). The container is published only on `127.0.0.1:3000`; do not change that binding to a public interface.

## Automated demo reports

The repository includes a manually triggered end-to-end workflow that starts the isolated OWASP Juice Shop lab, runs moprix against `127.0.0.1:3000`, and exercises PDF, JSON, CSV inventory and comparison exports. To generate real demo deliverables, open [Actions → Demo lab integration → Run workflow](https://github.com/ikergarciaf/moprix/actions/workflows/demo-lab.yml). When the run finishes, download the `moprix-demo-lab-reports` artifact. The reports are generated from the current demo container; findings can vary with the upstream Juice Shop image. The workflow binds the target to loopback and always attempts to stop the container.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

Tests use local TCP, HTTP and TLS services and mocked DNS/HTTP responses. They do not require scanning public systems. CI covers Python 3.11–3.13 and Windows.

Contribution guidance: [English](CONTRIBUTING.md) · [Español](CONTRIBUTING.es.md).  
Security policy: [English](SECURITY.md) · [Español](SECURITY.es.md).

## Author and development

moprix is a personal project created and maintained by **Iker García Fernández**. Its scope, priorities and development have been shaped iteratively, with attention to module behaviour, limitations and the usefulness of its reports.

AI tools have been used as support for programming, review and documentation tasks. Project direction, scope decisions and ongoing maintenance remain the author's responsibility.

- GitHub: [@ikergarciaf](https://github.com/ikergarciaf)
- Issues and feature requests: [GitHub Issues](https://github.com/ikergarciaf/moprix/issues)

## License

MIT. See [LICENSE](LICENSE).
