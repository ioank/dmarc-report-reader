"""Command line: dmarc-report-reader <files or folders> [--domain x] [--csv] [--resolve]"""

from __future__ import annotations

import argparse
import csv
import socket
import sys
from pathlib import Path

from .parse import load_file
from .summary import summarise

SUFFIXES = (".xml", ".zip", ".gz")


def _files(paths):
    for p in map(Path, paths):
        if p.is_dir():
            yield from sorted(f for f in p.rglob("*") if f.suffix.lower() in SUFFIXES)
        else:
            yield p


def _host(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (OSError, ValueError):
        return ""


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="dmarc-report-reader", description="Summarise DMARC aggregate reports.")
    ap.add_argument("paths", nargs="+", help="report files (.xml, .zip, .gz) or folders of them")
    ap.add_argument("--domain", help="only count reports for this domain")
    ap.add_argument("--csv", action="store_true", help="print one CSV row per sending server")
    ap.add_argument("--resolve", action="store_true", help="look up the hostname of each sending server")
    args = ap.parse_args(argv)

    reports, skipped = [], []
    for f in _files(args.paths):
        try:
            reports.extend(load_file(f))
        except Exception as e:  # keep going; one bad file should not stop the rest
            skipped.append(f"{f}: {e}")

    s = summarise(reports, args.domain)
    hosts = {src.ip: _host(src.ip) for src in s.sources} if args.resolve else {}

    if args.csv:
        w = csv.writer(sys.stdout)
        w.writerow(["source_ip", "hostname", "messages", "dmarc_pass", "dmarc_fail", "dkim_aligned", "spf_aligned", "reporters"])
        for src in s.sources:
            w.writerow([src.ip, hosts.get(src.ip, ""), src.total, src.passed, src.failed, src.dkim_ok, src.spf_ok, ";".join(sorted(src.reporters))])
    else:
        if not s.reports:
            print("No reports found.")
        else:
            span = f"{s.begin:%d %b %Y} to {s.end:%d %b %Y}"
            print(f"\n{', '.join(sorted(s.domains))}  |  {s.reports} report(s)  |  {span}")
            print(f"{s.total} messages, {s.passed} passed DMARC ({s.pass_rate:.1f}%), {s.total - s.passed} failed\n")
            print(f"  {'Sending server':<40}{'Msgs':>7}{'Pass':>7}{'Fail':>7}  DKIM  SPF")
            for src in s.sources:
                name = src.ip + (f" ({hosts[src.ip]})" if hosts.get(src.ip) else "")
                print(f"  {name[:39]:<40}{src.total:>7}{src.passed:>7}{src.failed:>7}  "
                      f"{'ok' if src.dkim_ok == src.total else ('some' if src.dkim_ok else 'no'):<6}"
                      f"{'ok' if src.spf_ok == src.total else ('some' if src.spf_ok else 'no')}")
            print("")
            if any(src.failed for src in s.sources):
                print("Servers with failures are either a service you use that is not set up yet,")
                print("or someone sending as your domain without permission.\n")
    for line in skipped:
        print(f"Skipped {line}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
