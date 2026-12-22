# Changelog

## Unreleased

- Require ReportLab 5.1.3 or newer and Python 3.11+ to use the maintained PDF dependency chain.

- Hardened HTTP banner handling so response cookies, credentials and response bodies are not copied into reports or exports.
- Added offline report regeneration from saved JSON assessments, without repeating network requests.
- Added Spanish and English PDF, HTML and Markdown reports, with Spanish as the CLI default.
- Added plain-language impact explanations for HTTP headers, web configuration and TLS findings, plus context explaining how severity should be interpreted.
- Expanded TCP discovery across every unique IPv4/IPv6 address returned by DNS and retained the address associated with each open port.
- Added resolved IP addresses beside open ports in terminal, Markdown, HTML and PDF reporting.
- Clarified that port discovery uses TCP connect only and does not scan UDP; aligned user guides with the supported Python 3.11+ runtime.
- Added reproducible installation instructions pinned to the current release and clarified how to upgrade to a selected tag.
- Added structured GitHub issue forms and a pull request template to improve bug reports, feature proposals and review quality.
- Corrected the Spanish contribution guide's project branding.
- Updated GitHub Actions dependencies for Python setup, checkout, artifact upload and CodeQL.
- Added scheduled dependency updates and automated Python dependency and CodeQL security checks.
- Documented semantic versioning and the release checklist for repeatable, verifiable releases.

## 0.12.0 - 2026-12-21

- Added Linux Bash and Windows PowerShell scheduled-assessment helpers with timestamped JSON history, a rolling baseline, optional custom TCP ports and PDF change reports.
- Hardened crawler URL normalisation so malformed ports and IPv6 authorities in remote links are ignored instead of aborting the crawl.
- Added an end-to-end Docker demo workflow that generates and validates PDF/JSON assessments, JSON/CSV inventories and PDF comparison reports from the isolated Juice Shop lab.
- Expanded CI to exercise the monitoring helpers on Linux and Windows and restricted the standard CI token to read-only repository contents.

## 0.11.0 - 2026-12-21

- Added a normalised asset inventory command with JSON/CSV export, spreadsheet formula-injection protection and terminal output sanitisation.
- Prevented TLS day-countdown changes from creating false-positive scan differences; certificate expiry timestamps remain compared.

## 0.10.0

- Added `moprix compare` to compare saved JSON assessments, tracking changes in TCP ports, DNS subdomains, web pages/forms/parameters/resources, technology clues, HTTP configuration and TLS metadata.
- Added standard and deep combined profiles; deep mode expands TCP coverage and runs the bounded same-origin crawler when a web service is detected.
- Added stable MOP finding identifiers to structured, terminal, HTML and PDF reports.
- Added executive, technical and combined PDF deliverables with a CLI `--report-mode` selector.
- Added a local Docker demo lab and automated Windows x64 executable packaging, SHA-256 checksum generation and GitHub Release attachment.

## 0.9.0

- Added a same-origin web crawler for discovered links, page titles, forms and parameter names, technology hints, linked resources, redirects, robots.txt and sitemap.xml.
- Added strict page, depth, request, response-size, timeout and inter-request delay limits; requests are sequential and forms are never submitted.
- Respects robots.txt, stays within the starting origin, and observes redirects without following them.
- Added crawler results to terminal, Markdown, HTML and PDF reports, with regression tests and bilingual user guidance.


## 0.8.0

- Added a focused web configuration command for cookie security attributes, CORS response behaviour and HTTP methods advertised by OPTIONS.
- Added bounded, low-impact GET/OPTIONS checks that do not follow redirects, submit forms or modify application data.
- Included web findings, evidence and remediation guidance in terminal, Markdown, HTML and PDF reports.


## 0.7.0

- Simplified first-run experience: a bare target now runs the quick profile and interactive mode no longer blocks on a confirmation prompt.
- Removed the mandatory `--i-have-permission` CLI flag while retaining clear authorization and scope requirements in the documentation.
- Updated shell completions, installation guidance for Kali/Debian, bilingual user documentation and CLI regression tests.

## 0.6.0

- Added professional PDF security assessment reports with executive summary, severity counts, evidence, remediation guidance, successful checks, technical observations and scope limitations.
- Preserved HTML, JSON and Markdown exports and added explicit successful HTTP header check reporting.
- Added ReportLab as a runtime dependency for PDF generation and updated bilingual documentation and tests.


## 0.5.0

- Rebranded the project as moprix and renamed the Python package and command to `moprix`.
- Replaced the terminal artwork with a compact, high-contrast text banner that keeps moprix readable in Windows, Linux and macOS terminals.
- Added a plain-text banner reference under `docs/banner.txt` and aligned the man page, completions, Docker image, documentation and CI with the new identity.
- Kept the core network modules based on the Python standard library; PDF generation uses ReportLab. Authorization remains an operator responsibility and is documented in the CLI guidance.

## 0.4.0

- Previous release under the name Reconza: package and CLI rename, bilingual documentation, logo and terminal identity.

## 0.3.0

- Added direct, interactive and advanced usage modes, plus a quick reconnaissance profile.
- Made subdomain enumeration opt-in and improved bounded port parsing, IPv4/IPv6 support and conservative HTTP probing.
- Added response-based technology fingerprinting and standalone HTML reports with escaped output.

## 0.2.0

- Added TLS trust reporting, URL targets, colored output, progress, JSON output, exit codes, shell completion, man page, Dockerfile and CI.

## 0.1.0

- Initial TCP, HTTP header, DNS subdomain, TLS and reporting functionality.
