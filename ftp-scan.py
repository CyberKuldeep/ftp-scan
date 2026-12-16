#!/usr/bin/env python3
"""ftp-scan — defensive FTP exposure checker.

For systems you own or are explicitly authorised to test: banner and
known-old-version matching (observation only), a single anonymous-login
attempt (no credential guessing/brute force), and FTPS (AUTH TLS via
FEAT) advertisement. Author: Kuldeep Pal. MIT. Standard library only.
"""
from __future__ import annotations
import argparse, ftplib, ipaddress, json, socket, sys, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

__version__ = "1.1.0"
VULN_LIST = Path(__file__).resolve().parent / "vulnerable_versions.txt"
MAX_LISTING = 20

def load_vulnerable_versions(path=VULN_LIST):
    entries = []
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return entries
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        sig, _, note = line.partition("#")
        if sig.strip():
            entries.append({"signature": sig.strip(), "note": note.strip()})
    return entries

def match_vulnerable(banner, entries):
    if not banner:
        return []
    return [e for e in entries if e["signature"].lower() in banner.lower()]

def parse_targets(target, max_hosts=256):
    if "/" in target:
        net = ipaddress.ip_network(target, strict=False)
        if net.num_addresses > max_hosts + 2:  # size check before expanding
            raise ValueError(f"range has {net.num_addresses} addresses, over the "
                             f"--max-hosts limit of {max_hosts}; narrow it or raise the limit deliberately")
        return [str(ip) for ip in net.hosts()]
    if not target.strip():
        raise ValueError("empty target")
    return [target.strip()]

def parse_ports(value):
    ports = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        port = int(part)
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range: {port}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise ValueError("no ports given")
    if len(ports) > 100:
        raise ValueError("refusing to scan more than 100 ports per host")
    return ports

def _finding(severity, title, detail):
    return {"severity": severity, "title": title, "detail": detail}

def check_anonymous(host, port, timeout):
    """One anonymous-login attempt; capped listing; FEAT response."""
    result = {"allowed": False, "listing": [], "feat": "", "error": None}
    ftp = ftplib.FTP()
    try:
        ftp.connect(host, port, timeout=timeout)
        try:
            result["feat"] = ftp.sendcmd("FEAT")
        except ftplib.all_errors:
            result["feat"] = ""
        ftp.login("anonymous", "anonymous@example.com")
        result["allowed"] = True
        try:
            result["listing"] = ftp.nlst()[:MAX_LISTING]
        except ftplib.all_errors:
            result["listing"] = []
    except ftplib.error_perm:
        result["allowed"] = False
    except (ftplib.all_errors, OSError) as exc:
        result["error"] = str(exc)
    finally:
        try:
            ftp.quit()
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass
    return result

def scan_host(host, ports, timeout=3.0, delay=0.1, entries=None):
    if entries is None:
        entries = load_vulnerable_versions()
    host_result = {"host": host, "ports": []}
    for port in ports:
        if delay:
            time.sleep(delay)  # rate limiting
        entry = {"port": port, "open": False, "banner": "", "findings": []}
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                sock.settimeout(timeout)
                raw = sock.recv(1024)
            entry["open"] = True
            entry["banner"] = raw.decode("utf-8", errors="replace").strip()
        except OSError as exc:
            entry["error"] = str(exc)
            host_result["ports"].append(entry)
            continue
        for m in match_vulnerable(entry["banner"], entries):
            entry["findings"].append(_finding(
                "high", "Known-old FTP version in banner",
                f"Banner matches '{m['signature']}'" + (f" ({m['note']})" if m["note"] else "")
                + ". Banner match only — confirm the real version and patch status."))
        if entry["banner"]:
            entry["findings"].append(_finding("low", "FTP banner disclosed",
                                              f"Server greeting: {entry['banner'][:200]}"))
        anon = check_anonymous(host, port, timeout)
        entry["anonymous_login"] = anon["allowed"]
        entry["anonymous_listing"] = anon["listing"]
        if anon["allowed"]:
            entry["findings"].append(_finding(
                "high", "Anonymous FTP login allowed",
                "Anyone can log in without credentials"
                + (f"; {len(anon['listing'])} entries listed (capped)." if anon["listing"] else ".")))
        if anon["feat"] and "AUTH TLS" not in anon["feat"].upper():
            entry["findings"].append(_finding(
                "medium", "Explicit FTPS (AUTH TLS) not advertised",
                "FEAT does not list AUTH TLS; credentials/data may travel in clear text."))
        elif not anon["feat"]:
            entry["findings"].append(_finding(
                "info", "FTPS support unknown",
                "Server did not answer FEAT, so AUTH TLS support could not be confirmed."))
        host_result["ports"].append(entry)
    return host_result

def render_text(report):
    lines = [f"ftp-scan {__version__} — {report['started_at']}"]
    for host in report["results"]:
        for p in host["ports"]:
            if not p["open"]:
                lines.append(f"[-] {host['host']}:{p['port']} closed/unreachable")
                continue
            lines.append(f"[+] {host['host']}:{p['port']} open — {p['banner'] or 'no banner'}")
            for f in p["findings"]:
                lines.append(f"    [{f['severity'].upper()}] {f['title']}: {f['detail']}")
            for name in p.get("anonymous_listing", []):
                lines.append(f"        └─ {name}")
    return "\n".join(lines)

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Defensive FTP exposure checker (anonymous login, banner, FTPS). "
                    "Use only on systems you own or are authorised to test.")
    parser.add_argument("-t", "--target", required=True, help="Host, IP, or CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument("--ports", default="21", help="Comma-separated ports (default: 21, max 100)")
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--delay", type=float, default=0.1, help="Delay between connections per host (rate limiting)")
    parser.add_argument("--workers", type=int, default=5, help="Parallel hosts, 1-20")
    parser.add_argument("--max-hosts", type=int, default=256)
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    parser.add_argument("-o", "--output", help="Also write report to file (.json writes JSON)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Compatibility flag; output is already detailed")
    parser.add_argument("--version", action="version", version=f"ftp-scan {__version__}")
    args = parser.parse_args(argv)
    try:
        targets = parse_targets(args.target, max_hosts=args.max_hosts)
        ports = parse_ports(args.ports)
    except ValueError as exc:
        parser.error(str(exc))
    if args.timeout <= 0 or args.delay < 0:
        parser.error("--timeout must be > 0 and --delay >= 0")
    entries = load_vulnerable_versions()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, 20))) as pool:
        results = list(pool.map(lambda h: scan_host(h, ports, args.timeout, args.delay, entries), targets))
    report = {"tool": "ftp-scan", "version": __version__, "started_at": started,
              "target": args.target, "ports": ports, "results": results}
    text = render_text(report)
    print(json.dumps(report, indent=2) if args.json else text)
    if args.output:
        content = json.dumps(report, indent=2) if (args.json or args.output.endswith(".json")) else text
        Path(args.output).write_text(content + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    sys.exit(main())
