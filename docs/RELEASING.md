# Release process

This document describes how to prepare and publish a moprix release without changing an already published version.

## Version numbering

moprix follows Semantic Versioning: `MAJOR.MINOR.PATCH`.

- **PATCH** (for example, `0.12.1`): backward-compatible bug fixes and small corrections.
- **MINOR** (for example, `0.13.0`): backward-compatible functionality or meaningful improvements.
- **MAJOR** (for example, `1.0.0`): a stable public milestone or an incompatible change that requires a major version increment.

While the major version is `0`, the public interface may still evolve before the first stable release. Do not promise compatibility beyond what the documentation and release notes state.

The version in `pyproject.toml` is the package release version. Keep `moprix/__init__.py`, the CLI/user-agent version sources, the man page and other displayed version references synchronized. Search the repository for the previous version before opening the release pull request.

## Before opening a release pull request

1. Confirm the working tree and `main` are clean and up to date.
2. Run the full test suite on supported Python versions and Windows.
3. Run the Docker demo workflow and inspect the generated PDF, JSON, CSV and comparison artifacts.
4. Check installation from a clean virtual environment and verify `moprix --version`.
5. Update all version references and add a concise `CHANGELOG.md` entry under the new version.
6. Review documentation, CLI help, package contents and known limitations.
7. Open a focused release pull request. Do not merge while required checks are failing.

## Publishing

1. Open a release pull request that synchronizes `pyproject.toml`, `moprix/__init__.py`, the changelog and compatibility documentation.
2. Merge only after CI, Windows smoke tests, CodeQL, dependency audit and the demo-lab workflow pass.
3. A package-version change on `main` starts the gated `Release moprix` workflow. It reruns the test suite, performs the bounded authorized-site validation configured in that workflow, regenerates PDF/HTML/Markdown reports from saved JSON without uploading target reports, builds and smoke-tests the Windows x64 executable, calculates SHA-256, then creates the tag and GitHub Release.
4. Verify that the release tag points to the intended commit and that `moprix.exe` and `moprix.exe.sha256` are attached. Compare the downloaded executable's SHA-256 with the published checksum.
5. Update the stable release tag in the English and Spanish README installation commands to the newly published version.

The release workflow deliberately does not publish assessment reports: they can contain infrastructure metadata belonging to the target. A release is not complete merely because a tag exists; the release page, correct commit, successful build and expected assets must all be checked.

## After publishing

- Never move or reuse a published version tag.
- Never silently replace release assets. If an asset is wrong, document the correction and publish a new patch version where appropriate.
- Keep the next work in the `Unreleased` section of the changelog.
- Publish to PyPI only after the package metadata, clean installation and distribution process have been reviewed separately.
- Keep a record of what was tested locally and what was tested only in CI.

## Release checklist

- [ ] Version references are synchronized.
- [ ] Changelog contains only the release's relevant changes.
- [ ] Unit and integration tests pass.
- [ ] Linux and Windows smoke tests pass.
- [ ] Docker demo artifacts have been inspected.
- [ ] Release tag points to the intended `main` commit.
- [ ] GitHub Release notes describe this release, not the entire project history.
- [ ] Windows executable and SHA-256 checksum are attached and verified.
- [ ] Installation instructions have been checked from a clean environment.
