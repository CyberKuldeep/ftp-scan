# ftp-scan

A small, defensive FTP exposure checker in pure Python (standard library only). Point it at a server you own or are authorised to test and it reports — with severity ratings — whether anonymous login is allowed, whether the banner matches a known-old version, and whether explicit FTPS is advertised. No credential guessing, no brute force, no exploitation.

## Features

- Banner grabbing + known-old-version matching (`vulnerable_versions.txt`, banner match = observation, not proof)
- Single anonymous-login check with a capped directory listing
- FTPS check: is `AUTH TLS` advertised via `FEAT`?
- Severity-rated findings (info / low / medium / high), text or JSON output
- Host, IP or CIDR targets with a `--max-hosts` safety cap; validated `--ports`
- Rate limiting (`--delay`), per-connection `--timeout`, bounded `--workers`
- Zero dependencies; unit tests included

## Install

Requires Python 3.9+.

```bash
git clone https://github.com/CyberKuldeep/ftp-scan.git
cd ftp-scan
python3 ftp-scan.py --help
```

## Usage

```bash
# Single host, default port 21
python3 ftp-scan.py -t 192.168.1.10

# Custom ports, JSON report to file
python3 ftp-scan.py -t ftp.example.com --ports 21,2121 --json -o report.json

# A small authorised range, gentler pacing
python3 ftp-scan.py -t 192.168.1.0/24 --delay 0.5 --workers 5
```

## Example output

Real run against a local test FTP server:

```text
ftp-scan 1.1.0 — 2026-12-16T19:14:45+00:00
[+] 127.0.0.1:2121 open — 220 (vsFTPd 3.0.5)
    [LOW] FTP banner disclosed: Server greeting: 220 (vsFTPd 3.0.5)
    [HIGH] Anonymous FTP login allowed: Anyone can log in without credentials; 2 entries listed (capped).
    [MEDIUM] Explicit FTPS (AUTH TLS) not advertised: FEAT does not list AUTH TLS; credentials/data may travel in clear text.
        └─ pub
        └─ readme.txt
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Roadmap

- Optional implicit-FTPS (port 990) TLS handshake check
- CVE references alongside each vulnerable-version signature
- HTML report export

## Authorised use only

Use this tool only on systems you own or have explicit written permission to test. Unauthorised scanning may be illegal. The author is not responsible for misuse.

## Author

Kuldeep Pal — [github.com/CyberKuldeep](https://github.com/CyberKuldeep)

## License

MIT — see [LICENSE](LICENSE).
