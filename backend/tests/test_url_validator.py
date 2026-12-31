import pytest

from dataclasses import FrozenInstanceError

from app.security.url_validator import (
    URLValidationError,
    ValidatedURL,
    validate_hostname,
    validate_url,
)


# ==========================================
# 1. Valid URLs - 8 tests
# ==========================================

@pytest.mark.parametrize(

    "url,expected",

    [

        (
            "https://example.com",
            "example.com",
        ),

        (
            "https://www.example.com",
            "www.example.com",
        ),

        (
            "https://example.com/",
            "example.com",
        ),

        (
            "https://example.com:443",
            "example.com",
        ),

        (
            "https://EXAMPLE.COM",
            "example.com",
        ),

        (
            "HTTPS://example.com",
            "example.com",
        ),

        (
            "https://api.example.com",
            "api.example.com",
        ),

        (
            "https://example.com.",
            "example.com",
        ),

    ],

)
def test_valid_urls(url, expected):

    result = validate_url(url)

    assert result.hostname == expected

    assert result.port == 443

    assert result.scheme == "https"


# ==========================================
# 2. Invalid Schemes - 6 tests
# ==========================================

@pytest.mark.parametrize(

    "url",

    [

        "http://example.com",
        "ftp://example.com",
        "file:///etc/passwd",
        "ssh://example.com",
        "example.com",
        "//example.com",

    ],

)
def test_invalid_schemes(url):

    with pytest.raises(URLValidationError):

        validate_url(url)


# ==========================================
# 3. Restricted Ports - 5 tests
# ==========================================

@pytest.mark.parametrize(

    "url",

    [

        "https://example.com:80",
        "https://example.com:8443",
        "https://example.com:22",
        "https://example.com:0",
        "https://example.com:65536",

    ],

)
def test_restricted_ports(url):

    with pytest.raises(URLValidationError):

        validate_url(url)


# ==========================================
# 4. Direct IP Addresses - 8 tests
# ==========================================

@pytest.mark.parametrize(

    "url",

    [

        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://192.168.1.1",
        "https://169.254.169.254",
        "https://8.8.8.8",
        "https://[::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[2001:4860:4860::8888]",

    ],

)
def test_direct_ip_addresses(url):

    with pytest.raises(URLValidationError):

        validate_url(url)


# ==========================================
# 5. Restricted Hostnames - 7 tests
# ==========================================

@pytest.mark.parametrize(

    "hostname",

    [

        "localhost",
        "localhost.localdomain",
        "server.internal",
        "server.local",
        "metadata.google.internal",
        "server.lan",
        "service.onion",

    ],

)
def test_restricted_hostnames(hostname):

    with pytest.raises(URLValidationError):

        validate_hostname(hostname)


# ==========================================
# 6. Malformed URLs - 12 tests
# ==========================================

@pytest.mark.parametrize(

    "url",

    [

        "",
        "https://",
        "https://user@example.com",
        "https://user:password@example.com",
        "https://example.com?token=value",
        "https://example.com#fragment",
        "https://example.com/private",
        "https://example.com\\path",
        "https://example%2ecom",
        " https://example.com",
        "https://example.com\n",
        "https://example.com:",

    ],

)
def test_malformed_urls(url):

    with pytest.raises(URLValidationError):

        validate_url(url)


# ==========================================
# 7. Additional Security Checks - 4 tests
# ==========================================

def test_maximum_url_length():

    url = "https://" + ("a" * 2048) + ".com"

    with pytest.raises(URLValidationError):

        validate_url(url)


def test_ambiguous_numeric_hostname():

    with pytest.raises(URLValidationError):

        validate_url("https://0x7f.0x0.0x0.0x1")


def test_normalized_url():

    result = validate_url(
        "https://EXAMPLE.COM:443/"
    )

    assert result.normalized_url == (
        "https://example.com"
    )


def test_validated_target_is_immutable():

    result = ValidatedURL(
        hostname="example.com"
    )

    with pytest.raises(FrozenInstanceError):

        result.hostname = "localhost"
