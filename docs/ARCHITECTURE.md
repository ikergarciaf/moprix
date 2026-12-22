# moprix architecture

## Purpose

moprix is a bounded reconnaissance toolkit for the initial stage of an authorized security assessment. It collects externally observable information about TCP services, HTTP configuration, TLS, DNS names and linked web content.

It is not a vulnerability scanner, exploit framework, anonymity tool or replacement for Nmap. Results are clues that require manual validation.

## Execution flow

1. **Target input** — the CLI accepts a domain, IP address or URL. It does not verify ownership, authorization or the agreed scope.
2. **TCP discovery** — a TCP connect scan checks the selected ports, identifies common services and may collect a short banner. HTTP HEAD probes are restricted to recognized plaintext web ports.
3. **HTTP assessment** — header checks and response-based technology fingerprinting inspect HTTP responses. The `web` command sends one GET request with a test Origin and one OPTIONS request to review cookie attributes, CORS behaviour and advertised methods.
4. **Web surface discovery** — `crawl` requests `robots.txt`, optionally reads same-origin sitemap URLs, then follows discovered same-origin links within configured page, depth, request, response-size and timeout limits. Requests are sequential and paced. It records linked assets without fetching them as crawl pages, records form metadata without submitting forms, and observes redirects without following them.
5. **TLS inspection** — the TLS module reports certificate metadata, trust status and the protocol/cipher negotiated by the inspection connection.
6. **Optional DNS discovery** — wordlist-based subdomain resolution is a separate command and is opt-in in the standard full profile.
7. **Reporting** — structured results can be rendered as terminal output, JSON, Markdown, standalone HTML or PDF.

## Usage profiles

| Entry point | Intended use | Modules |
|---|---|---|
| `moprix TARGET` / `quick` | Fast first look | Common TCP ports, HTTP headers and technology hints, TLS when detected |
| `moprix` | Guided operation | Interactive selection of a profile or module |
| Focused subcommands | Specific checks | Ports, headers, web configuration, crawler, subdomains or TLS |
| `all` | Standard or deep combined assessment | `standard`: common ports and HTTP/TLS checks. `deep`: ports 1–1024 plus common ports and a bounded web crawl. Subdomains remain opt-in. |

## Inventory and change tracking

The inventory command creates a normalised view of hosts, IP addresses and TCP services present in a saved report. It does not open new connections or imply that discovered subdomains were port-scanned. compare ignores the rolling TLS days_left countdown to avoid artificial daily changes while still comparing the certificate's actual expiry timestamp.

## Module boundaries

- `cli.py` — argument parsing and orchestration; it does not enforce authorization.
- `ports.py` — TCP connect scanning, service labels and conservative banner collection.
- `headers.py` — HTTP security-header checks and indicative scoring.
- `web_assessment.py` — cookie, CORS and HTTP method observations.
- `fingerprint.py` — bounded HTTP response sampling and technology signatures.
- `crawler.py` — same-origin link discovery, robots/sitemap parsing, form metadata and linked resource inventory.
- `tls.py` — certificate metadata, trust result and negotiated TLS properties.
- `subdomains.py` — wordlist loading, DNS resolution and heuristic wildcard filtering.
- `compare.py` — compares saved JSON reports across ports, subdomains, web surface, technology, HTTP and TLS inventory.
- `inventory.py` — normalises hosts, IP addresses and TCP services for JSON/CSV export.
- `report.py` and `pdf_report.py` — terminal, JSON, Markdown, HTML and PDF output; assign stable finding identifiers.

## Low-impact and privacy behaviour

- HTTP modules identify themselves with a moprix User-Agent; they do not impersonate a browser.
- The crawler uses sequential requests, a configurable delay (minimum 0.5 seconds), a request budget and response-size/timeout limits.
- The crawler stays on the starting origin, respects published robots.txt exclusions, does not submit forms, does not follow redirects, and does not brute-force paths.
- Linked assets are recorded as metadata; they are not downloaded by the crawler.
- Subdomain enumeration is opt-in in the full profile.
- There is no proxy rotation, identity spoofing, WAF/IDS evasion or anonymity guarantee. Target servers and network providers can still record source IP, timestamps, request paths and User-Agent.
- The CLI does not verify authorization or technically enforce the scope. The operator must obtain permission and configure a suitable target.

## Interpretation limits

moprix reports observations, not proof that a vulnerability exists or that a system is secure.

- TCP connect scanning is not a SYN scan; firewalls and rate limits can affect results.
- Open ports are not vulnerabilities by themselves. Banners may be hidden, altered or misleading.
- Technology signatures can produce false positives.
- Header grades are indicative, not a complete application security rating.
- CORS and advertised HTTP methods require manual interpretation in the context of the application's intended policy.
- TLS reports the negotiated protocol and cipher for the inspection connection; it does not enumerate every protocol version or cipher the endpoint supports. Certificate trust evaluation performs a second handshake.
- DNS wildcard filtering is heuristic. Wordlist results are not exhaustive.
- The crawler only sees pages reachable through discovered links or supported sitemap entries within its budgets. JavaScript-rendered routes, authenticated areas, unlinked paths, forms requiring interaction and content blocked by robots.txt may not be discovered.
- HTTP checks may encounter redirects or server-specific behaviour; findings should be confirmed manually.
- moprix does not exploit vulnerabilities, perform credential attacks, validate CVEs or certify security.

## Testing strategy

Tests use local TCP, HTTP and TLS services and mocked DNS/HTTP responses. CI tests Python 3.11–3.13, builds the package and runs a Windows smoke-test job. These tests validate implemented behaviour but cannot guarantee compatibility with every network, server, proxy or operating system configuration.
