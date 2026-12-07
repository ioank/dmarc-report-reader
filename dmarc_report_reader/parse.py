"""Open DMARC report files (.xml, .zip, .gz) and turn them into plain records."""

from __future__ import annotations

import gzip
import io
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

# Reports are small. Anything bigger after unpacking is refused, which also
# stops a zip or gzip bomb from filling memory.
MAX_BYTES = 50 * 1024 * 1024


@dataclass
class Record:
    source_ip: str
    count: int
    header_from: str
    disposition: str
    dkim_aligned: bool
    spf_aligned: bool
    dkim_domains: list[str] = field(default_factory=list)
    spf_domain: str = ""

    @property
    def passed(self) -> bool:
        # DMARC passes when either DKIM or SPF passes and is aligned.
        return self.dkim_aligned or self.spf_aligned


@dataclass
class Report:
    reporter: str
    report_id: str
    begin: datetime
    end: datetime
    domain: str
    policy: str
    records: list[Record]


def _text(node, path, default=""):
    found = node.find(path) if node is not None else None
    return (found.text or "").strip() if found is not None and found.text else default


def _when(value: str) -> datetime:
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError):
        return datetime.fromtimestamp(0, tz=timezone.utc)


def parse_xml(data: bytes) -> Report:
    if b"<!DOCTYPE" in data[:2048].upper() or b"<!ENTITY" in data.upper():
        raise ValueError("report contains a DOCTYPE or entity, which real DMARC reports never do")
    root = ET.fromstring(data)
    # Some reporters add a namespace; strip it so paths stay simple.
    for el in root.iter():
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    if root.tag != "feedback":
        raise ValueError("not a DMARC aggregate report")

    meta = root.find("report_metadata")
    policy = root.find("policy_published")
    records = []
    for rec in root.findall("record"):
        row = rec.find("row")
        auth = rec.find("auth_results")
        records.append(
            Record(
                source_ip=_text(row, "source_ip"),
                count=int(_text(row, "count", "0") or 0),
                header_from=_text(rec, "identifiers/header_from").lower(),
                disposition=_text(row, "policy_evaluated/disposition", "none"),
                dkim_aligned=_text(row, "policy_evaluated/dkim") == "pass",
                spf_aligned=_text(row, "policy_evaluated/spf") == "pass",
                dkim_domains=[_text(d, "domain") for d in (auth.findall("dkim") if auth is not None else [])
                              if _text(d, "result") == "pass"],
                spf_domain=_text(auth, "spf/domain"),
            )
        )
    return Report(
        reporter=_text(meta, "org_name", "unknown"),
        report_id=_text(meta, "report_id"),
        begin=_when(_text(meta, "date_range/begin")),
        end=_when(_text(meta, "date_range/end")),
        domain=_text(policy, "domain").lower(),
        policy=_text(policy, "p", "none"),
        records=records,
    )


def _read_limited(stream) -> bytes:
    data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("file is larger than 50 MB once unpacked")
    return data


def load_file(path: str | Path) -> list[Report]:
    """Return every report inside one file. Zips can hold more than one."""
    path = Path(path)
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        with gzip.open(io.BytesIO(raw)) as fh:
            return [parse_xml(_read_limited(fh))]
    if raw[:4] == b"PK\x03\x04":
        reports = []
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for info in zf.infolist():
                if info.filename.lower().endswith(".xml"):
                    if info.file_size > MAX_BYTES:
                        raise ValueError(f"{info.filename} is larger than 50 MB once unpacked")
                    with zf.open(info) as fh:
                        reports.append(parse_xml(_read_limited(fh)))
        return reports
    return [parse_xml(raw)]
