"""tests/test_engines.py — unit tests for query generation."""

import unittest

from dorkgen.engines import ALL_ENGINES, ENGINE_MAP
from dorkgen.parser import parse


def _queries_for(engine_name: str, raw: str):
    engine = ENGINE_MAP[engine_name]
    target = parse(raw)
    return engine.queries(target)


class TestShodan(unittest.TestCase):

    def test_root_domain_generates_queries(self):
        qs = _queries_for("shodan", "example.com")
        self.assertGreater(len(qs), 0)

    def test_hostname_query_present(self):
        qs = _queries_for("shodan", "example.com")
        labels = [q.label for q in qs]
        self.assertIn("Exact hostname", labels)

    def test_ssl_query_present(self):
        qs = _queries_for("shodan", "example.com")
        queries = [q.query for q in qs]
        self.assertTrue(any("ssl" in q for q in queries))

    def test_path_target_adds_extra_query(self):
        qs_plain = _queries_for("shodan", "example.com")
        qs_path  = _queries_for("shodan", "https://app.example.com/login")
        self.assertGreater(len(qs_path), len(qs_plain))

    def test_invalid_target_returns_empty(self):
        qs = _queries_for("shodan", "not valid!")
        self.assertEqual(qs, [])


class TestFofa(unittest.TestCase):

    def test_base64_link_generated(self):
        qs = _queries_for("fofa", "example.com")
        links = [q.url for q in qs if q.url]
        self.assertTrue(any("qbase64=" in link for link in links))

    def test_domain_query_present(self):
        qs = _queries_for("fofa", "example.com")
        queries = [q.query for q in qs]
        self.assertTrue(any('domain="example.com"' in q for q in queries))


class TestCensys(unittest.TestCase):

    def test_tls_cert_query_present(self):
        qs = _queries_for("censys", "api.example.com")
        queries = [q.query for q in qs]
        self.assertTrue(any("tls.certificates" in q for q in queries))

    def test_wildcard_cert_query_present(self):
        qs = _queries_for("censys", "api.example.com")
        queries = [q.query for q in qs]
        self.assertTrue(any("*.example.com" in q for q in queries))


class TestZoomEye(unittest.TestCase):

    def test_generates_queries(self):
        qs = _queries_for("zoomeye", "example.com")
        self.assertGreater(len(qs), 0)

    def test_ssl_query_present(self):
        qs = _queries_for("zoomeye", "example.com")
        queries = [q.query for q in qs]
        self.assertTrue(any("ssl:" in q for q in queries))


class TestHunt(unittest.TestCase):

    def test_domain_suffix_query_present(self):
        qs = _queries_for("hunt", "example.com")
        queries = [q.query for q in qs]
        self.assertTrue(any("domain.suffix" in q for q in queries))


class TestNetlas(unittest.TestCase):

    def test_generates_queries(self):
        qs = _queries_for("netlas", "example.com")
        self.assertGreater(len(qs), 0)

    def test_path_query_added(self):
        qs = _queries_for("netlas", "https://app.example.com/login")
        labels = [q.label for q in qs]
        self.assertTrue(any("path" in label.lower() for label in labels))


class TestAllEngines(unittest.TestCase):

    def test_all_engines_produce_output_for_valid_target(self):
        target = parse("api.example.com")
        for engine in ALL_ENGINES:
            qs = engine.queries(target)
            self.assertGreater(
                len(qs), 0,
                msg=f"Engine {engine.name!r} returned no queries for api.example.com",
            )

    def test_all_engines_return_empty_for_invalid_target(self):
        target = parse("")
        for engine in ALL_ENGINES:
            qs = engine.queries(target)
            self.assertEqual(
                qs, [],
                msg=f"Engine {engine.name!r} should return [] for invalid target",
            )

    def test_all_query_strings_non_empty(self):
        target = parse("example.com")
        for engine in ALL_ENGINES:
            for dq in engine.queries(target):
                self.assertTrue(
                    dq.query.strip(),
                    msg=f"Empty query string in engine {engine.name!r}, label: {dq.label!r}",
                )


if __name__ == "__main__":
    unittest.main()
