/*
 * TLS Reality Lab: offline native endpoint policy.
 * No DNS, TLS handshake, socket creation or network connection occurs here.
 * Policy matches the conservative Python public-native destination contract.
 */
#include "tls_public_destination_policy.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stddef.h>
#include <string.h>

typedef struct {
    const char *prefix;
    unsigned int length;
} IpPrefix;

static const IpPrefix blocked_ipv4[] = {
    {"0.0.0.0", 8}, {"10.0.0.0", 8}, {"100.64.0.0", 10},
    {"127.0.0.0", 8}, {"169.254.0.0", 16}, {"172.16.0.0", 12},
    {"192.0.0.0", 24}, {"192.0.2.0", 24}, {"192.31.196.0", 24},
    {"192.52.193.0", 24}, {"192.88.99.0", 24}, {"192.168.0.0", 16},
    {"192.175.48.0", 24}, {"198.18.0.0", 15}, {"198.51.100.0", 24},
    {"203.0.113.0", 24}, {"224.0.0.0", 4}, {"240.0.0.0", 4}
};

/*
 * IPv6 first requires 2000::/3, excluding mapped, scoped, ULA,
 * multicast, NAT64 and other non-global-unicast address spaces.
 */
static const IpPrefix blocked_ipv6[] = {
    {"2001::", 23}, {"2001:db8::", 32}, {"2002::", 16},
    {"2620:4f:8000::", 48}, {"3fff::", 20}
};

static const char *const blocked_hostnames[] = {
    "localhost", "localhost.localdomain", "metadata",
    "metadata.google.internal", "instance-data"
};

static const char *const blocked_suffixes[] = {
    ".localhost", ".local", ".internal", ".lan", ".home", ".corp",
    ".onion", ".test", ".invalid", ".example", ".arpa"
};

static size_t bounded_length(const char *text, size_t maximum)
{
    if (text == NULL) {
        return maximum + 1;
    }
    for (size_t i = 0; i <= maximum; ++i) {
        if (text[i] == '\0') {
            return i;
        }
    }
    return maximum + 1;
}

static int is_lower_alpha(char c)
{
    return c >= 'a' && c <= 'z';
}

static int is_digit(char c)
{
    return c >= '0' && c <= '9';
}

static int is_hex(char c)
{
    return is_digit(c) || (c >= 'a' && c <= 'f');
}

static int numeric_label(const char *p, size_t n)
{
    size_t start = 0;
    int hexadecimal = n > 2 && p[0] == '0' && p[1] == 'x';
    if (hexadecimal) {
        start = 2;
    }

    for (size_t i = start; i < n; ++i) {
        if (hexadecimal ? !is_hex(p[i]) : !is_digit(p[i])) {
            return 0;
        }
    }
    return 1;
}

static int valid_hostname(const char *hostname)
{
    size_t length = bounded_length(hostname, TLS_PUBLIC_MAX_HOSTNAME);
    if (length == 0 || length > TLS_PUBLIC_MAX_HOSTNAME) {
        return 0;
    }

    for (size_t i = 0; i < sizeof(blocked_hostnames) / sizeof(blocked_hostnames[0]); ++i) {
        if (strcmp(hostname, blocked_hostnames[i]) == 0) {
            return 0;
        }
    }
    for (size_t i = 0; i < sizeof(blocked_suffixes) / sizeof(blocked_suffixes[0]); ++i) {
        size_t n = strlen(blocked_suffixes[i]);
        if (length >= n && strcmp(hostname + length - n, blocked_suffixes[i]) == 0) {
            return 0;
        }
    }

    size_t start = 0;
    size_t labels = 0;
    int all_numeric = 1;
    int last_has_alpha = 0;

    for (size_t i = 0; i <= length; ++i) {
        if (i != length && hostname[i] != '.') {
            char c = hostname[i];
            if (!is_lower_alpha(c) && !is_digit(c) && c != '-') {
                return 0;
            }
            continue;
        }

        size_t n = i - start;
        if (n == 0 || n > 63 || hostname[start] == '-' || hostname[i - 1] == '-') {
            return 0;
        }

        last_has_alpha = 0;
        for (size_t j = start; j < i; ++j) {
            if (is_lower_alpha(hostname[j])) {
                last_has_alpha = 1;
            }
        }

        if (!numeric_label(hostname + start, n)) {
            all_numeric = 0;
        }

        ++labels;
        start = i + 1;
    }

    return labels >= 2 && last_has_alpha && !all_numeric;
}

static int prefix_matches(
    const unsigned char *address,
    const unsigned char *network,
    unsigned int bits
)
{
    unsigned int bytes = bits / 8;
    unsigned int remainder = bits % 8;

    if (memcmp(address, network, bytes) != 0) {
        return 0;
    }
    if (remainder == 0) {
        return 1;
    }

    unsigned int mask = (0xffu << (8u - remainder)) & 0xffu;
    return (address[bytes] & mask) == (network[bytes] & mask);
}

static int address_is_allowed(
    int family,
    const unsigned char *address,
    const IpPrefix *blocked,
    size_t count
)
{
    unsigned int maximum_bits = family == AF_INET ? 32u : 128u;
    for (size_t i = 0; i < count; ++i) {
        unsigned char network[16] = {0};
        /* A policy-table error is a rejection, not an allow. */
        if (blocked[i].length > maximum_bits ||
            inet_pton(family, blocked[i].prefix, network) != 1) {
            return 0;
        }
        if (prefix_matches(address, network, blocked[i].length)) {
            return 0;
        }
    }
    return 1;
}

int tls_public_destination_prepare(
    const char *numeric_ip,
    const char *hostname,
    TlsPublicDestination *destination
)
{
    if (destination == NULL) {
        return 0;
    }
    memset(destination, 0, sizeof(*destination));

    size_t ip_length = bounded_length(numeric_ip, INET6_ADDRSTRLEN - 1);
    if (ip_length == 0 || ip_length >= INET6_ADDRSTRLEN ||
        !valid_hostname(hostname)) {
        return 0;
    }

    char canonical[INET6_ADDRSTRLEN];
    struct in_addr ipv4;
    struct in6_addr ipv6;

    if (inet_pton(AF_INET, numeric_ip, &ipv4) == 1) {
        if (inet_ntop(AF_INET, &ipv4, canonical, sizeof(canonical)) == NULL ||
            strcmp(canonical, numeric_ip) != 0 ||
            !address_is_allowed(AF_INET, (const unsigned char *)&ipv4,
                blocked_ipv4, sizeof(blocked_ipv4) / sizeof(blocked_ipv4[0]))) {
            return 0;
        }

        struct sockaddr_in endpoint;
        memset(&endpoint, 0, sizeof(endpoint));
#ifdef __APPLE__
        endpoint.sin_len = sizeof(endpoint);
#endif
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(TLS_PUBLIC_PORT);
        endpoint.sin_addr = ipv4;
        memcpy(&destination->address, &endpoint, sizeof(endpoint));
        destination->address_length = sizeof(endpoint);

    } else if (inet_pton(AF_INET6, numeric_ip, &ipv6) == 1) {
        const unsigned char *bytes = ipv6.s6_addr;

        if (inet_ntop(AF_INET6, &ipv6, canonical, sizeof(canonical)) == NULL ||
            strcmp(canonical, numeric_ip) != 0 ||
            (bytes[0] & 0xe0u) != 0x20u ||
            !address_is_allowed(AF_INET6, bytes, blocked_ipv6,
                sizeof(blocked_ipv6) / sizeof(blocked_ipv6[0]))) {
            return 0;
        }

        struct sockaddr_in6 endpoint;
        memset(&endpoint, 0, sizeof(endpoint));
#ifdef __APPLE__
        endpoint.sin6_len = sizeof(endpoint);
#endif
        endpoint.sin6_family = AF_INET6;
        endpoint.sin6_port = htons(TLS_PUBLIC_PORT);
        endpoint.sin6_addr = ipv6;
        memcpy(&destination->address, &endpoint, sizeof(endpoint));
        destination->address_length = sizeof(endpoint);

    } else {
        return 0;
    }

    /* valid_hostname established that this string fits the fixed buffer. */
    memcpy(destination->hostname, hostname, strlen(hostname) + 1);
    return 1;
}
