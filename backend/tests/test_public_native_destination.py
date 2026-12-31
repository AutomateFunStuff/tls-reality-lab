"""Offline policy regression tests; no real DNS or TCP connections."""

import unittest
from unittest.mock import patch

from app.security.destination_pinning import PinnedDestination
from app.security.dns_resolver import ResolvedDestination
from app.security.public_native_destination import (
    PublicNativeDestinationError,
    build_public_native_destination_arguments,
    pin_public_native_destination,
    validate_public_native_destination,
    validate_public_native_hostname,
    validate_public_native_ip,
    validate_public_native_port,
)


# Constants are input fixtures only. Nothing connects to these addresses.
HOST = "example.com"
IPV4 = "93.184.216.34"
IPV6 = "2606:4700::1111"


def resolved(*addresses, hostname=HOST, port=443):
    return ResolvedDestination(hostname=hostname, port=port, addresses=addresses)


class PublicNativeDestinationTests(unittest.TestCase):
    def test_ipv4_pin(self):
        target = pin_public_native_destination(resolved(IPV4))
        self.assertEqual((target.hostname, target.ip_address, target.port),
                         (HOST, IPV4, 443))

    def test_ipv6_pin(self):
        target = pin_public_native_destination(resolved(IPV6))
        self.assertEqual(target.address_family, "IPv6")
        self.assertEqual(target.ip_address, IPV6)

    def test_preferred_ipv4(self):
        self.assertEqual(pin_public_native_destination(
            resolved(IPV6, IPV4)).ip_address, IPV4)

    def test_preferred_ipv6(self):
        self.assertEqual(pin_public_native_destination(
            resolved(IPV4, IPV6), preferred_family="IPv6").ip_address, IPV6)

    def test_family_fallback_uses_validated_answer(self):
        self.assertEqual(pin_public_native_destination(
            resolved(IPV4), preferred_family="IPv6").ip_address, IPV4)

    def test_invalid_family(self):
        for value in (None, 4, "ipv4", [], "IPv7"):
            with self.subTest(value=value), self.assertRaises(PublicNativeDestinationError):
                pin_public_native_destination(resolved(IPV4), preferred_family=value)

    def test_ipv4_restrictions(self):
        for address in (
            "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1",
            "169.254.169.254", "172.16.0.1", "192.168.1.1",
            "192.0.2.1", "198.18.0.1", "198.51.100.1",
            "203.0.113.1", "224.0.0.1", "240.0.0.1",
            "255.255.255.255",
        ):
            with self.subTest(address=address), self.assertRaises(PublicNativeDestinationError):
                validate_public_native_ip(address)

    def test_ipv6_restrictions(self):
        for address in (
            "::", "::1", "::ffff:127.0.0.1", "::ffff:93.184.216.34",
            "64:ff9b::5db8:d822", "64:ff9b:1::1", "100::1",
            "2001::1", "2001:db8::1", "2002::1", "3fff::1",
            "fc00::1", "fe80::1", "fe80::1%en0", "ff00::1",
        ):
            with self.subTest(address=address), self.assertRaises(PublicNativeDestinationError):
                validate_public_native_ip(address)

    def test_additional_special_purpose_exclusions(self):
        for address in (
            "192.31.196.1", "192.52.193.1", "192.88.99.2",
            "192.175.48.1", "2001:3::1", "2620:4f:8000::1",
        ):
            with self.subTest(address=address), self.assertRaises(PublicNativeDestinationError):
                validate_public_native_ip(address)

    def test_noncanonical_and_invalid_addresses(self):
        for value in (
            None, 123, "", "example.com", "093.184.216.034",
            " 93.184.216.34", "93.184.216.34:443", "2606:4700:0:0:0:0:0:1111",
            "2606:4700::ABCD", "[2606:4700::1111]", "2606:4700::1111%en0",
        ):
            with self.subTest(value=value), self.assertRaises(PublicNativeDestinationError):
                validate_public_native_ip(value)

    def test_hostname_restrictions(self):
        for value in (
            None, 123, "", "localhost", "a.internal", "a.local",
            "127.0.0.1", "93.184.216.34", "https://example.com",
            "example.com/path", "example.com:443", "-x.com",
            "a..com", "a b.com", "a.com\x00", "EXAMPLE.COM",
            "example.com.", "tést.com", "a.123",
        ):
            with self.subTest(value=value), self.assertRaises(PublicNativeDestinationError):
                validate_public_native_hostname(value)

    def test_port_is_exact_integer_443(self):
        validate_public_native_port(443)
        for value in (True, 443.0, "443", 80, 8443, 0, None):
            with self.subTest(value=value), self.assertRaises(PublicNativeDestinationError):
                validate_public_native_port(value)

    def test_mixed_answers_fail_closed(self):
        for addresses in ((IPV4, "127.0.0.1"),
                          ("::1", IPV6),
                          (IPV4, "192.88.99.2")):
            with self.subTest(addresses=addresses), self.assertRaises(PublicNativeDestinationError):
                pin_public_native_destination(resolved(*addresses))

    def test_empty_answer_set(self):
        with self.assertRaises(PublicNativeDestinationError):
            pin_public_native_destination(resolved())

    def test_too_many_answers(self):
        with self.assertRaises(PublicNativeDestinationError):
            pin_public_native_destination(resolved(*([IPV4] * 33)))

    def test_answer_collection_type(self):
        for value in ([IPV4], IPV4, None, {IPV4}):
            with self.subTest(value=value), self.assertRaises(PublicNativeDestinationError):
                pin_public_native_destination(ResolvedDestination(HOST, 443, value))

    def test_noncanonical_resolved_hostname(self):
        with self.assertRaises(PublicNativeDestinationError):
            pin_public_native_destination(resolved(IPV4, hostname="EXAMPLE.COM"))

    def test_noninteger_resolved_port(self):
        with self.assertRaises(PublicNativeDestinationError):
            pin_public_native_destination(resolved(IPV4, port=443.0))

    def test_reject_nonpinned_inputs(self):
        for value in (None, IPV4, resolved(IPV4), {"hostname": HOST}):
            with self.subTest(value=value), self.assertRaises(PublicNativeDestinationError):
                build_public_native_destination_arguments(value)

    def test_reject_nonresolved_inputs(self):
        for value in (None, HOST, PinnedDestination(HOST, IPV4)):
            with self.subTest(value=value), self.assertRaises(PublicNativeDestinationError):
                pin_public_native_destination(value)

    def test_validate_returns_fresh_pin(self):
        original = PinnedDestination(HOST, IPV4)
        fresh = validate_public_native_destination(original)
        self.assertEqual(original, fresh)
        self.assertIsNot(original, fresh)

    def test_changed_pin_revalidated(self):
        for field, value in (("port", 443.0), ("ip_address", "127.0.0.1"),
                             ("hostname", "internal.local"), ("port", 8443)):
            with self.subTest(field=field, value=value):
                original = PinnedDestination(HOST, IPV4)
                object.__setattr__(original, field, value)
                with self.assertRaises(PublicNativeDestinationError):
                    build_public_native_destination_arguments(original)

    def test_extra_exclusion_applies_to_existing_pin(self):
        original = PinnedDestination(HOST, IPV4)
        object.__setattr__(original, "ip_address", "192.31.196.1")
        with self.assertRaises(PublicNativeDestinationError):
            build_public_native_destination_arguments(original)

    def test_ipv4_arguments_are_bare_numeric_ip_and_hostname(self):
        self.assertEqual(build_public_native_destination_arguments(
            PinnedDestination(HOST, IPV4)), (IPV4, HOST))

    def test_ipv6_arguments_have_no_brackets_or_port(self):
        self.assertEqual(build_public_native_destination_arguments(
            PinnedDestination(HOST, IPV6)), (IPV6, HOST))

    def test_policy_does_not_use_dns_sockets_or_processes(self):
        with (
            patch("socket.getaddrinfo", side_effect=AssertionError("DNS forbidden")) as dns,
            patch("socket.socket", side_effect=AssertionError("socket forbidden")) as sock,
            patch("subprocess.Popen", side_effect=AssertionError("process forbidden")) as proc,
        ):
            pin = pin_public_native_destination(resolved(IPV4, IPV6))
            self.assertEqual(build_public_native_destination_arguments(pin), (IPV4, HOST))
            dns.assert_not_called()
            sock.assert_not_called()
            proc.assert_not_called()


if __name__ == "__main__":
    unittest.main()
