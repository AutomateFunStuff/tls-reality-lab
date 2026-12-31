"""Offline cross-language destination-policy checks.

Compiles only the native destination guard and test harness. Neither program
opens a socket or resolves a hostname. All IPs are inert input fixtures.
"""

import ipaddress
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from app.security.public_native_destination import (
    PublicNativeDestinationError,
    validate_public_native_hostname,
    validate_public_native_ip,
)


HOST = "example.com"
IPV4 = "93.184.216.34"
IPV6 = "2606:4700::1111"

NATIVE_DIR = Path(__file__).resolve().parent / "native"


class NativeDestinationPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        compiler = shutil.which("cc")
        if compiler is None:
            raise RuntimeError("C compiler required for native policy tests.")

        temp = tempfile.TemporaryDirectory(prefix="tls-public-destination-")
        cls.addClassCleanup(temp.cleanup)
        cls.binary = Path(temp.name) / "tls_public_destination_check"
        result = subprocess.run(
            [
                compiler, "-std=c11", "-Wall", "-Wextra", "-Werror",
                "-pedantic", "-O2",
                str(NATIVE_DIR / "tls_public_destination_policy.c"),
                str(NATIVE_DIR / "tls_public_destination_check.c"),
                "-o", str(cls.binary),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=30,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.decode("utf-8", errors="replace"))

    def run_native(self, *args):
        return subprocess.run(
            [str(self.binary), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=3,
            check=False,
        )

    def assert_accept(self, ip, hostname=HOST):
        result = self.run_native(ip, hostname)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {
            "source": "NATIVE_DESTINATION_POLICY",
            "network_scope": "OFFLINE_ONLY",
            "status": "ACCEPTED",
            "address_family": "IPv4" if ipaddress.ip_address(ip).version == 4 else "IPv6",
            "port": 443,
        })

    def assert_reject(self, ip, hostname=HOST):
        result = self.run_native(ip, hostname)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")
        self.assertEqual(result.stderr, b"DESTINATION_POLICY_REJECTED\n")

    def assert_parity(self, ip, hostname=HOST):
        try:
            validate_public_native_ip(ip)
            validate_public_native_hostname(hostname)
        except PublicNativeDestinationError:
            self.assert_reject(ip, hostname)
        else:
            self.assert_accept(ip, hostname)

    def test_public_ipv4_and_ipv6(self):
        for ip in (IPV4, IPV6, "8.8.8.8", "2001:4860:4860::8888"):
            with self.subTest(ip=ip):
                self.assert_accept(ip)
                self.assert_parity(ip)

    def test_fixed_cli_argument_count(self):
        for args in ((), (IPV4,), (IPV4, HOST, "443"), (IPV4, HOST, "8443")):
            with self.subTest(args=args):
                result = self.run_native(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(result.stderr, b"INVALID_ARGUMENT_COUNT\n")

    def test_known_restricted_ipv4(self):
        addresses = (
            "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1",
            "169.254.169.254", "172.16.0.1", "192.0.0.9", "192.0.2.1",
            "192.31.196.1", "192.52.193.1", "192.88.99.2",
            "192.168.1.1", "192.175.48.1", "198.18.0.1", "198.51.100.1",
            "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
        )
        for ip in addresses:
            with self.subTest(ip=ip):
                self.assert_reject(ip)
                self.assert_parity(ip)

    def test_known_restricted_ipv6(self):
        addresses = (
            "::", "::1", "::ffff:93.184.216.34", "::ffff:127.0.0.1",
            "64:ff9b::5db8:d822", "64:ff9b:1::1", "100::1",
            "2001::1", "2001:3::1", "2001:db8::1", "2002::1",
            "2620:4f:8000::1", "3fff::1", "4000::1", "5f00::1",
            "fc00::1", "fe80::1", "fec0::1", "ff00::1",
        )
        for ip in addresses:
            with self.subTest(ip=ip):
                self.assert_reject(ip)
                self.assert_parity(ip)

    def test_malformed_and_noncanonical_ips(self):
        for ip in (
            "", "localhost", HOST, "93.184.216.34:443", "093.184.216.034",
            "0x7f000001", "2130706433", "127.1", " 93.184.216.34",
            "93.184.216.34\n", "[2606:4700::1111]", "2606:4700::1111%en0",
            "2606:4700:0:0:0:0:0:1111", "2606:4700::ABCD", "x" * 1000,
        ):
            with self.subTest(ip=ip):
                self.assert_reject(ip)
                self.assert_parity(ip)

    def test_hostnames_rejected(self):
        for hostname in (
            "", "localhost", "localhost.localdomain", "metadata.google.internal",
            "a.local", "a.internal", "a.lan", "a.home", "a.corp", "a.onion",
            "a.test", "a.invalid", "a.example", "a.arpa", "EXAMPLE.COM",
            "example.com.", "-a.com", "a-.com", "a..com", "a.123",
            "0x7f.0x0.0x0.0x1", "127.0.0.1", "example.com:443",
            "https://example.com", "example.com/path", "a b.com",
            "a\n.com", "tést.com", "a" * 64 + ".com", "a" * 1024,
        ):
            with self.subTest(hostname=hostname):
                self.assert_reject(IPV4, hostname)
                self.assert_parity(IPV4, hostname)

    def test_hostnames_accepted(self):
        for hostname in (
            "www.example.com", "a-b.example.com", "xn--bcher-kva.de",
            "1.example.com", "a" * 63 + ".com",
            ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61)),
        ):
            with self.subTest(hostname=hostname):
                self.assert_accept(IPV4, hostname)
                self.assert_parity(IPV4, hostname)

    def test_ipv4_prefix_boundaries(self):
        prefixes = (
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
            "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
            "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24",
            "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
            "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
            "224.0.0.0/4", "240.0.0.0/4",
        )
        self.check_boundaries(prefixes, ipaddress.IPv4Address, 32)

    def test_ipv6_prefix_boundaries(self):
        prefixes = (
            "2000::/3", "2001::/23", "2001:db8::/32", "2002::/16",
            "2620:4f:8000::/48", "3fff::/20",
        )
        self.check_boundaries(prefixes, ipaddress.IPv6Address, 128)

    def check_boundaries(self, prefixes, address_type, bits):
        for prefix in prefixes:
            network = ipaddress.ip_network(prefix)
            start = int(network.network_address)
            end = int(network.broadcast_address)
            for number in (start - 1, start, end, end + 1):
                if 0 <= number < 2 ** bits:
                    ip = str(address_type(number))
                    with self.subTest(prefix=prefix, ip=ip):
                        self.assert_parity(ip)


if __name__ == "__main__":
    unittest.main()
