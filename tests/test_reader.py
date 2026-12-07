import gzip
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from dmarc_report_reader import load_file, parse_xml, summarise
from dmarc_report_reader.cli import main

SAMPLES = Path(__file__).parent / "samples"


class ParseTests(unittest.TestCase):
    def test_reads_google_report(self):
        [rep] = load_file(SAMPLES / "google.xml")
        self.assertEqual(rep.reporter, "google.com")
        self.assertEqual(rep.domain, "example.com")
        self.assertEqual(len(rep.records), 2)
        self.assertTrue(rep.records[0].passed)
        self.assertFalse(rep.records[1].passed)

    def test_handles_namespace(self):
        [rep] = load_file(SAMPLES / "outlook.xml")
        self.assertEqual(rep.reporter, "Outlook.com")
        self.assertTrue(rep.records[0].passed)  # DKIM alone is enough

    def test_reads_gzip_and_zip(self):
        xml = (SAMPLES / "google.xml").read_bytes()
        with tempfile.TemporaryDirectory() as d:
            gz = Path(d) / "r.xml.gz"
            gz.write_bytes(gzip.compress(xml))
            zp = Path(d) / "r.zip"
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("r.xml", xml)
            zp.write_bytes(buf.getvalue())
            self.assertEqual(load_file(gz)[0].report_id, "1111111111")
            self.assertEqual(load_file(zp)[0].report_id, "1111111111")

    def test_refuses_entities(self):
        with self.assertRaises(ValueError):
            parse_xml(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><feedback/>')

    def test_refuses_other_xml(self):
        with self.assertRaises(ValueError):
            parse_xml(b"<rss/>")


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.reports = load_file(SAMPLES / "google.xml") + load_file(SAMPLES / "outlook.xml")

    def test_totals(self):
        s = summarise(self.reports)
        self.assertEqual(s.total, 58)
        self.assertEqual(s.passed, 50)
        self.assertEqual(s.reports, 2)
        self.assertEqual(s.sources[0].ip, "198.51.100.7")  # most failures first

    def test_duplicates_counted_once(self):
        s = summarise(self.reports + load_file(SAMPLES / "google.xml"))
        self.assertEqual(s.total, 58)

    def test_domain_filter(self):
        self.assertEqual(summarise(self.reports, "other.com").total, 0)

    def test_cli_runs(self):
        self.assertEqual(main([str(SAMPLES), "--csv"]), 0)


if __name__ == "__main__":
    unittest.main()
