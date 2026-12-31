/* Offline CLI test harness, not a remotely connecting TLS probe. */
#include "tls_public_destination_policy.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc != 3) {
        fputs("INVALID_ARGUMENT_COUNT\n", stderr);
        return 2;
    }

    TlsPublicDestination destination;
    if (!tls_public_destination_prepare(argv[1], argv[2], &destination)) {
        fputs("DESTINATION_POLICY_REJECTED\n", stderr);
        return 2;
    }

    unsigned int port;
    const char *family;
    char canonical[INET6_ADDRSTRLEN];

    if (destination.address.ss_family == AF_INET &&
        destination.address_length == sizeof(struct sockaddr_in)) {
        struct sockaddr_in endpoint;
        memcpy(&endpoint, &destination.address, sizeof(endpoint));
        if (inet_ntop(AF_INET, &endpoint.sin_addr, canonical, sizeof(canonical)) == NULL) {
            return 1;
        }
        port = ntohs(endpoint.sin_port);
        family = "IPv4";
    } else if (destination.address.ss_family == AF_INET6 &&
               destination.address_length == sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 endpoint;
        memcpy(&endpoint, &destination.address, sizeof(endpoint));
        if (endpoint.sin6_scope_id != 0 ||
            inet_ntop(AF_INET6, &endpoint.sin6_addr, canonical, sizeof(canonical)) == NULL) {
            return 1;
        }
        port = ntohs(endpoint.sin6_port);
        family = "IPv6";
    } else {
        fputs("INVALID_PREPARED_DESTINATION\n", stderr);
        return 1;
    }

    if (port != TLS_PUBLIC_PORT || strcmp(canonical, argv[1]) != 0 ||
        strcmp(destination.hostname, argv[2]) != 0) {
        fputs("INVALID_PREPARED_DESTINATION\n", stderr);
        return 1;
    }

    /* Never echo attacker-controlled input, or claim a TLS handshake. */
    if (printf("{\"source\":\"NATIVE_DESTINATION_POLICY\","
               "\"network_scope\":\"OFFLINE_ONLY\","
               "\"status\":\"ACCEPTED\","
               "\"address_family\":\"%s\",\"port\":%u}\n", family, port) < 0 ||
        fflush(stdout) != 0) {
        return 1;
    }
    return 0;
}
