# Security Policy

moprix is a reconnaissance tool for authorized security testing. Use it only on systems you own or are explicitly authorized to assess.

## Reporting a vulnerability

Please do not publish a vulnerability before it has been addressed.

- Report private security issues through the GitHub Security Advisory form for this repository.
- Include affected versions, reproduction steps, impact and a minimal proof of concept.
- Do not include credentials or sensitive data from real systems.

The maintainer aims to acknowledge valid reports within 7 days and provide an update after triage. This is a best-effort target, not a guaranteed service-level agreement.


## Temporary dependency advisory exception

The automated dependency audit currently excludes **CVE-2026-137940** in Pillow. The advisory affects the ImageMath integer division/modulo operators. moprix does not call ImageMath and does not process user-supplied image files; ReportLab is used only to compose PDFs from moprix-generated text and tables. This is a documented, temporary risk acceptance because the resolved PyPI Pillow release is 13.0.0 and the fixed release is not yet available from the package index at the time of this change. The exception must be removed as soon as a fixed Pillow release is available and validated. All other reported dependency vulnerabilities remain blocking.
