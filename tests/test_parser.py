"""tests/test_parser.py — unit tests for input normalization."""

import unittest

from dorkgen.parser import parse, parse_many


class TestRootDomain(unittest.TestCase):

    def test_simple_root_domain(self):
        t = parse("example.com")
        self.assertTrue(t.is_valid)
        self.assertEqual(t.hostname,    "example.com")
        self.assertEqual(t.root_domain, "example.com")
        self.assertEqual(t.subdomain,   "")
        self.assertEqual(t.tld,         "com")

    def test_root_domain_with_scheme(self):
        t = parse("https://example.com")
        self.assertTrue(t.is_valid)
        self.assertEqual(t.scheme,      "https")
        self.assertEqual(t.hostname,    "example.com")
        self.assertEqual(t.root_domain, "example.com")

    def test_uppercase_normalised(self):
        t = parse("EXAMPLE.COM")
        self.assertTrue(t.is_valid)
        self.assertEqual(t.hostname, "example.com")


class TestSubdomain(unittest.TestCase):

    def test_single_subdomain(self):
        t = parse("api.example.com")
        self.assertTrue(t.is_valid)
        self.assertEqual(t.hostname,    "api.example.com")
        self.assertEqual(t.root_domain, "example.com")
        self.assertEqual(t.subdomain,   "api")

    def test_deep_subdomain(self):
        t = parse("a.b.c.example.com")
        self.assertTrue(t.is_valid)
        self.assertEqual(t.root_domain, "example.com")
        self.assertEqual(t.subdomain,   "a.b.c")

    def test_two_part_tld(self):
        t = parse("app.example.co.uk")
        self.assertTrue(t.is_valid)
        self.assertEqual(t.tld,         "co.uk")
        self.assertEqual(t.root_domain, "example.co.uk")
        self.assertEqual(t.subdomain,   "app")


class TestURLPath(unittest.TestCase):

    def test_url_with_path(self):
        t = parse("https://app.example.com/login")
        self.assertTrue(t.is_valid)
        self.assertEqual(t.scheme,      "https")
        self.assertEqual(t.hostname,    "app.example.com")
        self.assertEqual(t.root_domain, "example.com")
        self.assertEqual(t.path,        "/login")
        self.assertTrue(t.has_path)

    def test_url_with_port(self):
        t = parse("http://example.com:8080/api/v1")
        self.assertTrue(t.is_valid)
        self.assertEqual(t.port, 8080)
        self.assertEqual(t.path, "/api/v1")

    def test_url_strips_query_from_hostname(self):
        t = parse("https://example.com/path?q=1")
        self.assertTrue(t.is_valid)
        self.assertEqual(t.hostname, "example.com")
        self.assertEqual(t.path,     "/path")

    def test_root_only_path_not_has_path(self):
        t = parse("https://example.com/")
        self.assertFalse(t.has_path)


class TestWildcard(unittest.TestCase):

    def test_wildcard_domain(self):
        t = parse("api.example.com")
        self.assertEqual(t.wildcard_domain, "*.example.com")

    def test_wildcard_root(self):
        t = parse("example.com")
        self.assertEqual(t.wildcard_domain, "*.example.com")


class TestInvalidInput(unittest.TestCase):

    def test_empty_string(self):
        t = parse("")
        self.assertFalse(t.is_valid)
        self.assertTrue(len(t.errors) > 0)

    def test_single_label(self):
        t = parse("localhost")
        self.assertFalse(t.is_valid)

    def test_invalid_characters(self):
        t = parse("not a domain!")
        self.assertFalse(t.is_valid)

    def test_ip_address_rejected(self):
        # IP addresses are not valid hostnames for this tool
        t = parse("192.168.1.1")
        self.assertFalse(t.is_valid)


class TestParseMany(unittest.TestCase):

    def test_skips_blank_and_comments(self):
        lines = [
            "",
            "# this is a comment",
            "example.com",
            "  ",
            "api.example.com",
        ]
        results = parse_many(lines)
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0].hostname, "example.com")
        self.assertEqual(results[1].hostname, "api.example.com")

    def test_handles_mixed_valid_invalid(self):
        lines = ["example.com", "not valid!", "api.test.org"]
        results = parse_many(lines)
        self.assertEqual(len(results), 3)
        self.assertTrue(results[0].is_valid)
        self.assertFalse(results[1].is_valid)
        self.assertTrue(results[2].is_valid)


if __name__ == "__main__":
    unittest.main()
