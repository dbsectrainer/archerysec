"""Webhook receivers must pass the outbound SSRF guard."""

from unittest import mock

from django.test import SimpleTestCase, override_settings

from common.validation import UnsafeTarget, validate_outbound_url


class OutboundUrlTest(SimpleTestCase):
    def test_rejects_non_http_schemes(self):
        for url in ("file:///etc/passwd", "gopher://example.com", "ftp://example.com"):
            with self.assertRaises(UnsafeTarget):
                validate_outbound_url(url)

    def test_rejects_metadata_and_private_addresses(self):
        for url in (
            "http://169.254.169.254/latest/meta-data",
            "http://metadata.google.internal/",
            "http://127.0.0.1:8000/",
            "http://10.0.0.5/hook",
            "http://[::1]/hook",
        ):
            with self.assertRaises(UnsafeTarget, msg=url):
                validate_outbound_url(url)

    def test_rejects_hostname_resolving_to_private_address(self):
        fake = [(2, 1, 6, "", ("10.1.2.3", 0))]
        with mock.patch("common.validation.socket.getaddrinfo", return_value=fake):
            with self.assertRaises(UnsafeTarget):
                validate_outbound_url("https://rebind.example.test/hook")

    @override_settings(ARCHERYSEC_ALLOW_PRIVATE_TARGETS=True)
    def test_private_allowed_when_explicitly_enabled(self):
        self.assertEqual(validate_outbound_url("http://10.0.0.5/hook"), "10.0.0.5")

    def test_metadata_blocked_even_when_private_allowed(self):
        with override_settings(ARCHERYSEC_ALLOW_PRIVATE_TARGETS=True):
            with self.assertRaises(UnsafeTarget):
                validate_outbound_url("http://169.254.169.254/")

    def test_public_ip_is_allowed(self):
        self.assertEqual(validate_outbound_url("https://93.184.216.34/h"), "93.184.216.34")
