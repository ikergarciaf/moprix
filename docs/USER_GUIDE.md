# moprix user guide

moprix is a lightweight command-line toolkit for the initial reconnaissance stage of an authorized security assessment. It collects observations; it does not exploit vulnerabilities or certify that a system is secure.

## Requirements

- Python 3.11 or newer.
- Windows, Linux or macOS.
- Network access to the authorized target.
- Explicit permission to assess the target.

## Recommended installation for first-time users

### Windows

1. Download `moprix.exe` and `moprix.exe.sha256` from [the latest release](https://github.com/ikergarciaf/moprix/releases/latest).
2. Keep both files in the same folder.
3. Open PowerShell in that folder and run:

```powershell
$expected = (Get-Content .\moprix.exe.sha256 -Raw).Trim().Split()[0]
$actual = (Get-FileHash .\moprix.exe -Algorithm SHA256).Hash.ToLower()
if ($actual -ne $expected) { throw "SHA-256 verification failed. Do not run the file." }
.\moprix.exe
```

Python and Git are not required. The executable targets Windows x64 and is not digitally signed; verify its checksum before use.

### Kali Linux / Debian

```bash
sudo apt update
sudo apt install -y git python3 python3-venv pipx
pipx ensurepath
pipx install "git+https://github.com/ikergarciaf/moprix.git@v0.15.1"
```

If the command is not found, reopen the terminal. Then run `moprix` to open the interactive menu.

## Install from source

### Windows PowerShell

```powershell
git clone https://github.com/ikergarciaf/moprix.git
cd moprix
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e .
moprix --help
```

If script activation is blocked, allow it only for the current PowerShell process:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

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

## Quick start and reading results

For a first, authorised assessment, run:

```bash
moprix example.com -o results/assessment.zip
```

The direct command uses the quick profile. The terminal prints a prioritised summary followed by detailed module results. The ZIP file contains a full PDF, standalone HTML, JSON with the original data, Markdown, a manifest and a short contents guide. Missing output directories are created automatically. If you only need one format, use its extension, for example `-o results/assessment.pdf`.

Interpret the summary as follows:

- **Critical / High / Medium / Low / Info:** prioritisation labels assigned to recorded observations.
- **Successful checks:** checks the module could confirm as passing; this is not the total number of possible tests.
- **Priority findings:** the highest-priority items. Full details are available in the module sections and exported report.
- **Skipped / unavailable:** modules that did not run or could not collect data. They are not negative results.

Severity does not prove exploitability. Review the evidence, application context and recommendation before communicating risk.

For automation, `--json` writes only JSON data to stdout; status messages go to stderr. You can save structured data and generate a PDF later without repeating network requests:

```bash
moprix example.com -o assessment.json
moprix report assessment.json -o results/report.pdf --report-mode full
moprix report assessment.json -o results/reports.zip\nmoprix report assessment.json -o results/summary.html
```

## Choose how to run it

### Direct target mode

```bash
moprix example.com
moprix 192.0.2.10
```

A target without a subcommand starts the quick profile. It scans the configured common TCP ports and performs web/TLS checks when an appropriate service is identified. It does not enumerate subdomains.

### Interactive mode

```bash
moprix
```

Choose between a quick scan (recommended for a first look) and a standard full scan. Enter the domain, IP or URL, then optionally provide a report filename. Use moprix only on systems you own or have explicit permission to assess.

### Focused commands

```bash
moprix ports example.com
moprix headers https://example.com
moprix web https://example.com
moprix crawl https://example.com --max-pages 30 --max-depth 2 --max-requests 40 --delay 1
moprix tls example.com --port 8443
moprix subdomains example.com
moprix all example.com --include-subdomains -o report.pdf
moprix all example.com --profile deep -o deep-report.pdf
```

The `crawl` command discovers same-origin links, page titles, parameter names, forms and linked resources. It parses `robots.txt` and same-origin sitemap URLs, respects robots exclusions when `robots.txt` is available, does not follow redirects or submit forms, and records linked assets without fetching them. Defaults are 30 pages, depth 2, 40 requests and a one-second delay. Configure them with `--max-pages`, `--max-depth`, `--max-requests` and `--delay` (minimum 0.5 seconds). It does not brute-force directories.

The `web` command sends one GET request with a harmless test Origin and one OPTIONS request to review cookie attributes, CORS response behaviour and advertised HTTP methods. It does not follow redirects, submit forms or modify application data. An advertised method is not automatically a vulnerability.

The `deep` profile expands TCP scanning to ports 1–1024 plus the common ports and runs the bounded web crawler when a web service is detected. Tune the crawler with `--max-pages`, `--max-depth`, `--max-requests` and `--delay`. Subdomain discovery still requires `--include-subdomains`.

### Reusable JSON profiles

You can store repeatable settings in a JSON file and load them with the all command:

```bash
moprix all example.com --profile-file examples/profiles/external-web.json -o report.pdf
```

The example profile in examples/profiles/external-web.json controls the profile type, TCP port list, timeout, worker count, crawler limits and optional subdomain discovery. Command-line options explicitly supplied in the same invocation take precedence over values in the file. Profile files are validated strictly; unknown keys, invalid ranges and malformed JSON are rejected. Review the target and authorisation scope before using a profile, especially when it enables subdomain discovery or disables TLS verification.


## Asset inventory

From a saved JSON report, run moprix inventory assessment.json -o inventory.csv or -o inventory.json. The inventory includes the target, discovered subdomains, IP addresses and observed TCP services. It does not imply that discovered subdomains were port-scanned.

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

## Compare assessments

Save two assessments as JSON and run `moprix compare before.json after.json -o changes.pdf`. The command compares ports, subdomains, pages, forms, parameter names, resources, technologies, HTTP findings and TLS metadata. It compares only modules present and valid in both reports. Make sure both assessments use equivalent scope and options before interpreting changes.

## Reports

Regenerate a report from a saved JSON assessment without scanning again: `moprix report assessment.json -o report.pdf`. HTML, Markdown and JSON are also supported.


Choose `--report-mode executive`, `--report-mode technical` or `--report-mode full` (default) to create a management summary, a technical deliverable or a combined PDF. Example: `moprix all example.com --report-mode executive -o executive.pdf`.

Use `-o` to write a report. Supported extensions are `.pdf`, `.html`, `.json` and `.md`. PDF is the recommended deliverable and includes an executive summary, findings, evidence, remediation guidance and limitations. HTML can be opened locally in a browser. Use `--json` to print JSON to standard output for scripts.

## Important interpretation limits

- moprix uses TCP connect scanning, not SYN scanning, and does not scan UDP.
- For a hostname that resolves to multiple unique IPv4/IPv6 addresses, moprix checks the selected TCP ports on each address and records the IP associated with every open port. The reported coverage is limited to the selected port list.
- Banners and technology signatures are clues, not proof; they can be hidden or spoofed.
- Header grades are indicative and are not a complete application security rating.
- TLS output reports the negotiated protocol, not every protocol version the server might support.
- Subdomain wordlist discovery sends DNS queries and should only be used within the authorized scope.
- moprix does not perform exploitation, credential attacks, CVE validation or intrusive vulnerability testing.

moprix does not provide anonymity: it identifies itself through its User-Agent, and the target server can log the source IP and requests. Always validate observations manually and keep written authorization and scope boundaries for every engagement.
