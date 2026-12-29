# Changelog

## 0.15.6 - 2026-12-29

- Completed Spanish localization for crawler form observations, depth labels, finding status values and HTML footer text.
- Routed dynamic HTML finding statuses and technical observations through the report translator.
- Added regression tests for the remaining mixed-language report strings.


## 0.15.5 - 2026-12-29

- Completed Spanish localization of PDF, HTML and Markdown report summaries and crawler labels.
- Added regression coverage for mixed-language report output and preserved technical identifiers.

## 0.15.4 - 2026-12-28

- Fixed Spanish HTML report translations for dynamic finding details, impact descriptions and remediation guidance.
- Translated the Markdown disclaimer consistently and clarified source assessment versus report renderer versions in PDF, HTML and ZIP metadata.
- Added report-generation timestamp and renderer version to bundle manifests and documented provenance in README.txt.
- Expanded regression coverage for Spanish report output and bundle metadata.

## 0.15.3 - 2026-12-23

- Fixed ZIP output validation for scan commands so it matches the report bundle renderer.
- Aligned installation instructions with the published release and clarified ZIP report support.

## Unreleased

## 0.15.2 - 2026-12-23

- Added consolidated ZIP report bundles containing PDF, standalone HTML, JSON, Markdown, a manifest and a contents guide, generated from one assessment.
- Enabled ZIP output when rendering saved reports and comparing assessments while preserving individual report formats.
- Hardened Spanish report localization to preserve technical identifiers and markup; fixed web-only Markdown rendering and PDF pagination.
- Expanded regression tests and updated Spanish and English user guides.

## 0.15.1 - 2026-12-23

- Simplified the interactive menu to quick scan, standard full scan and exit; optional report saving is available immediately after entering the target.
- Kept specialist modules and advanced settings available through explicit CLI commands.
- Updated the Spanish and English quick-start guides to match the simplified first-run workflow.

## 0.15.0 - 2026-12-22

- Added reusable, strictly validated JSON scan profiles for the `all` command, with explicit CLI options taking precedence.
- Added evidence-confidence labels and manual-validation status to HTTP header, web configuration and TLS findings; confidence describes observation quality, not exploitability.
- Added scan-scope-aware comparisons: reports record TCP ports tested and timeout, compare only common ports when coverage differs, and warn about crawler or legacy-report scope differences.
- Added elapsed phase timing to terminal progress and accurate stopped-state reporting when scans are interrupted or fail.
- Centralised the HTTP User-Agent so every probe reports the installed moprix version.
- Fixed Spanish PDF translation so translated content is rendered in paragraphs and tables; removed the duplicate HTML executive summary.
- Added an example custom profile and expanded Spanish and English user documentation.
- Expanded regression coverage for profiles, comparison scope, report output, confidence classification and progress handling.

## 0.14.0 - 2026-12-22

- Added a prioritised terminal assessment summary with severity totals, successful-check counts and the five highest-priority findings.
- Added an executive summary and prioritised findings table to standalone HTML reports, aligned with the canonical PDF finding aggregation.
- Improved the interactive menu with a guided deep-assessment option and initialized terminal styling consistently.
- Expanded the Spanish user guide with a first-run workflow and clear interpretation of findings, skipped modules and JSON output.
- Made the authorized-scan log cleanup workflow idempotent when the legacy run has already been removed.
- Added regression coverage for terminal and HTML report summaries.

## 0.13.0 - 2026-12-22

- Added Spanish and English PDF, HTML and Markdown reports, with Spanish as the CLI default.
- Added plain-language impact explanations for HTTP headers, web configuration and TLS findings, plus context explaining how severity should be interpreted.
- Added offline report regeneration from saved JSON assessments, without repeating network requests.
- Hardened HTTP banner handling so response cookies, credentials and response bodies are not copied into reports or exports.
- Expanded TCP discovery across every unique IPv4/IPv6 address returned by DNS and retained the address associated with each open port; reports now show resolved IPs beside open ports.
- Clarified TCP-only scanning scope and documented that UDP is not scanned.
- Require Python 3.11+ and ReportLab 5.1.3+ for the maintained PDF dependency chain.
- Updated GitHub Actions dependencies and aligned installation, compatibility and security documentation.
- Added a gated release workflow that validates tests, performs a bounded authorized-site assessment, builds the Windows executable and publishes a checksum-verified GitHub Release.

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
