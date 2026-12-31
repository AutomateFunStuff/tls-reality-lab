#ifndef TLS_PUBLIC_DESTINATION_POLICY_H
#define TLS_PUBLIC_DESTINATION_POLICY_H

#include <sys/socket.h>

#define TLS_PUBLIC_PORT 443
#define TLS_PUBLIC_MAX_HOSTNAME 253

/*
 * Prepared numeric endpoint. The hostname is only for SNI and X.509
 * verification; it must never be used for network address resolution.
 * Successful validation is not proof of DNS provenance or authorization.
 */
typedef struct {
    struct sockaddr_storage address;
    socklen_t address_length;
    char hostname[TLS_PUBLIC_MAX_HOSTNAME + 1];
} TlsPublicDestination;

/* Returns 1 on success, 0 on rejection. Clears output on failure. */
int tls_public_destination_prepare(
    const char *numeric_ip,
    const char *hostname,
    TlsPublicDestination *destination
);

#endif
