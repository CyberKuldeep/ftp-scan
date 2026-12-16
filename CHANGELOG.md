# Changelog

## 1.1.0 — 2026-12-17
- Fixed: blank lines in the vulnerable-version list could match every banner; the list is now loaded relative to the script (not the working directory) and parsed with optional notes.
- Fixed: non-UTF-8 banners no longer crash the scan; FTP connections are always closed; worker threads are bounded and joined; CIDR size is checked before expansion.
- Removed: full 1–65535 port sweep (`-p-`) and the unused `colorama` dependency — standard library only.
- Added: severity-rated findings, JSON output (`--json`, `-o report.json`), FTPS (AUTH TLS via FEAT) check, `--ports`, `--timeout`, `--delay` rate limiting, `--workers`/`--max-hosts` caps, capped anonymous listing, unit tests, `pyproject.toml`.
- Docs: rewritten README with authorised-use disclaimer; author corrected to Kuldeep Pal.

## 1.0.0
- Initial release: banner grabbing, anonymous-login check, CIDR targets.
