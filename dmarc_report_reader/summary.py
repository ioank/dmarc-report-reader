"""Add up records across reports, per sending server."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field


@dataclass
class Source:
    ip: str
    total: int = 0
    passed: int = 0
    dkim_ok: int = 0
    spf_ok: int = 0
    reporters: set[str] = field(default_factory=set)
    dispositions: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    @property
    def failed(self) -> int:
        return self.total - self.passed


@dataclass
class Summary:
    domains: set[str]
    reports: int
    begin: object
    end: object
    total: int
    passed: int
    sources: list[Source]

    @property
    def pass_rate(self) -> float:
        return 100.0 * self.passed / self.total if self.total else 0.0


def summarise(reports, domain: str | None = None) -> Summary:
    by_ip: dict[str, Source] = {}
    seen = set()
    domains = set()
    begin = end = None
    count = 0
    for rep in reports:
        if domain and rep.domain != domain.lower():
            continue
        # The same report can arrive twice; count it once.
        key = (rep.reporter, rep.report_id)
        if rep.report_id and key in seen:
            continue
        seen.add(key)
        count += 1
        domains.add(rep.domain)
        begin = rep.begin if begin is None or rep.begin < begin else begin
        end = rep.end if end is None or rep.end > end else end
        for r in rep.records:
            s = by_ip.setdefault(r.source_ip, Source(r.source_ip))
            s.total += r.count
            s.passed += r.count if r.passed else 0
            s.dkim_ok += r.count if r.dkim_aligned else 0
            s.spf_ok += r.count if r.spf_aligned else 0
            s.reporters.add(rep.reporter)
            s.dispositions[r.disposition] += r.count
    sources = sorted(by_ip.values(), key=lambda s: (-s.failed, -s.total))
    total = sum(s.total for s in sources)
    passed = sum(s.passed for s in sources)
    return Summary(domains, count, begin, end, total, passed, sources)
