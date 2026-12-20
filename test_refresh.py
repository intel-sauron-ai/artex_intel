"""Offline safety and regression tests. No network calls."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from shutil import copyfile

import publishers as pub
import refresh as job


class FeedTests(unittest.TestCase):
    def setUp(self):
        self.sources = job.read_table(job.ROOT / "sources.csv", job.SOURCES)
        self.rows = job.read_table(job.ROOT / "artex_iocs.csv", job.FIELDS)

    def test_baseline(self):
        job.validate(self.rows, self.sources)
        self.assertGreaterEqual(len(self.rows), 3536)

    def test_invalid_and_normalized(self):
        self.assertEqual(job.normalize("domain", " Example[.]EDU. "), ("domain", "example.edu"))
        self.assertEqual(job.normalize("ip", "2001:4860:0000:0000::8888"), ("ipv6", "2001:4860::8888"))
        for kind, value in (("ip", "10.0.0.1"), ("ipv4", "192.0.2.8"), ("ip", "224.0.0.2"),
                            ("ip", "8.8.8.8/32"), ("ipv4", "2001:4860::8888"), ("md5", "a" * 40),
                            ("sha256", "z" * 64), ("domain", "example.org"), ("domain", "*.vendor.org"),
                            ("user_agent", "=formula()"), ("user_agent", "aa\nbb")):
            with self.subTest(kind=kind, value=value), self.assertRaises(ValueError):
                job.normalize(kind, value)

    def test_only_explicit_artex_tags_and_supported_types(self):
        data = ("type,value,framework,source_url,reported,review_by\n"
                "domain,a[.]org,ARtex other,https://source.org/x,,\n"
                "domain,b.org,other,https://source.org/y,,\n"
                "domain,c.org,artex123,https://source.org/z,,\n"
                "ipv4,8.8.8.8/32,artex,https://source.org/x,,\n"
                "port,80,artex,https://source.org/x,,\n")
        self.assertEqual([o.value for o in pub.machine("TD", data)], ["a[.]org"])

    def test_rss_stays_on_publisher(self):
        data = b"""<rss><channel>
        <item><link>https://aws.amazon.com/blogs/security/artex-updates/</link></item>
        <item><link>https://aws.amazon.com.evil.test/blogs/security/artex/</link></item>
        <item><link>https://aws.amazon.com/blogs/security/../artex/</link></item>
        <item><link>https://aws.amazon.com/blogs/security/other/</link></item>
        </channel></rss>"""
        self.assertEqual([f.url for f in pub.discover("AWS", data)],
                         ["https://aws.amazon.com/blogs/security/artex-updates/"])

    def test_table_bounds(self):
        text = "8.8.4.4\nIndicators of compromise (IOC)\n8[.]8.8.8\nAdvanced hunting\n1.1.1.1"
        self.assertEqual(list(pub.report("CW", text)), [pub.Observation("ipv4", "8.8.8.8")])
        with self.assertRaises(ValueError):
            list(pub.report("CW", "unknown format"))

    def test_replay_and_preservation(self):
        today = "2026-12-20"
        item = pub.Observation("sha256", "a" * 64)
        feed = pub.Feed("SIG", "", "SIG", self.sources["SIG"]["url"])
        old = next(row.copy() for row in self.rows.values() if row["priority"] == "P1")
        entries = [(feed, item), (feed, item), (feed, pub.Observation(old["type"], old["indicator"]))]
        self.assertEqual(job.merge(self.rows, self.sources, entries, today)[0], 1)
        self.assertEqual(self.rows[item.value]["priority"], "P3")
        self.assertEqual(self.rows[old["indicator"]]["priority"], "P1")
        snapshot = job.encode(self.rows.values(), job.FIELDS)
        self.assertEqual(job.merge(self.rows, self.sources, entries, "2026-12-21"), (0, 0))
        self.assertEqual(snapshot, job.encode(self.rows.values(), job.FIELDS))

    def test_unavailable_or_malformed_feeds(self):
        def unavailable(url):
            raise OSError("offline")
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            root = Path(tmp)
            for name in ("artex_iocs.csv", "sources.csv"):
                copyfile(job.ROOT / name, root / name)
            with self.assertRaises(ValueError):
                job.main(root, True, unavailable)
            for f in root.iterdir():
                self.assertEqual(f.read_bytes(), (job.ROOT / f.name).read_bytes())

    def test_partial_failure_discards_whole_invalid_input(self):
        def fake(url):
            if url == pub.STATIC["RL"]:
                return b"ip,source\n8.8.8.8,source\n"
            if url == pub.STATIC["TAL"]:
                return b"ARTEX IPs:\n8.8.4.4\n"
            if url == pub.STATIC["S9"]:
                return b"type,indicator\nweb_user_agent,agent/1.0\nfavicon_sha256,invalid\n"
            raise OSError("offline")
        with contextlib.redirect_stdout(io.StringIO()):
            evidence, failures, counts = job.collect(self.sources, fake)
        self.assertIn("S9", failures)
        self.assertEqual(counts, {"TAL": 1, "RL": 1})
        self.assertEqual(len(evidence), 2)


if __name__ == "__main__":
    unittest.main()
