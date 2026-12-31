#ifndef TLS_PUBLIC_TLS_CLIENT_H
#define TLS_PUBLIC_TLS_CLIENT_H

#include <openssl/ssl.h>
#include "tls_public_destination_policy.h"

#define TLS_PUBLIC_IDENTIFIER_SIZE 129
#define TLS_PUBLIC_MAX_CHAIN 10
#define TLS_PUBLIC_TIMEOUT_MS 10000

#ifndef TLS_LAB_ENABLE_PUBLIC_NATIVE
#define TLS_LAB_ENABLE_PUBLIC_NATIVE 0
#endif
#if TLS_LAB_ENABLE_PUBLIC_NATIVE != 0 && TLS_LAB_ENABLE_PUBLIC_NATIVE != 1
#error "Invalid TLS_LAB_ENABLE_PUBLIC_NATIVE value"
#endif

typedef struct {
    char protocol[TLS_PUBLIC_IDENTIFIER_SIZE];
    char cipher[TLS_PUBLIC_IDENTIFIER_SIZE];
    char group[TLS_PUBLIC_IDENTIFIER_SIZE];
    char alternative_group[TLS_PUBLIC_IDENTIFIER_SIZE];
    char peer_signature[TLS_PUBLIC_IDENTIFIER_SIZE];
    long group_id;
    int peer_chain_length;
    int verified_chain_length;
    int handshake_completed;
    int certificate_verified;
    int hostname_verified;
} TlsPublicHandshakeEvidence;

typedef enum {
    TLS_PUBLIC_OK = 0,
    TLS_PUBLIC_EXECUTION_DISABLED,
    TLS_PUBLIC_DESTINATION_REJECTED,
    TLS_PUBLIC_GROUP_REJECTED,
    TLS_PUBLIC_CONFIGURATION_FAILED,
    TLS_PUBLIC_CONNECTION_FAILED,
    TLS_PUBLIC_DEADLINE_EXCEEDED,
    TLS_PUBLIC_HANDSHAKE_FAILED,
    TLS_PUBLIC_VERIFICATION_FAILED,
    TLS_PUBLIC_EVIDENCE_FAILED
} TlsPublicResult;

int tls_public_group_approved(const char *group);

/* Trust store comes from the future trusted application-owned CA loader.
 * No user input, default CA directories or callback-based verify bypass.
 * Caller owns the store; the returned context holds a reference.
 */
SSL_CTX *tls_public_tls_context(const char *group, X509_STORE *trust_store);

/* Configure SNI and certificate hostname checks without a socket. */
SSL *tls_public_tls_session(SSL_CTX *ctx, const TlsPublicDestination *destination);

/* Observer borrows the verified session only for the duration of the call. */
typedef int (*TlsPublicObserver)(SSL *, const char *, const TlsPublicHandshakeEvidence *);
int tls_public_collect_session(SSL *, const char *, TlsPublicHandshakeEvidence *);
TlsPublicResult tls_public_tls_connect_observed(
    const char *, const char *, const char *, X509_STORE *,
    TlsPublicHandshakeEvidence *, TlsPublicObserver
);

/* Internal native API, not a public CLI. Disabled in the default build.
 * The dedicated process must ignore SIGPIPE and enforce an outer deadline.
 * No DNS, application data, session serialization or secret export.
 */
TlsPublicResult tls_public_tls_connect(
    const char *numeric_ip, const char *hostname, const char *group,
    X509_STORE *trust_store, TlsPublicHandshakeEvidence *evidence
);

#endif
