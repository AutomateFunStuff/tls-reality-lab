#ifndef TLS_PUBLIC_CA_STORE_H
#define TLS_PUBLIC_CA_STORE_H

#include <openssl/x509_vfy.h>
#include <stddef.h>

#define TLS_PUBLIC_CA_MAX_BYTES (1024u * 1024u)
#define TLS_PUBLIC_CA_MAX_CERTIFICATES 256u

typedef enum {
    TLS_CA_OK = 0,
    TLS_CA_UNCONFIGURED,
    TLS_CA_FILE_REJECTED,
    TLS_CA_SIZE_REJECTED,
    TLS_CA_DIGEST_MISMATCH,
    TLS_CA_INVALID_PEM,
    TLS_CA_INVALID_ANCHOR,
    TLS_CA_DUPLICATE_ANCHOR,
    TLS_CA_LIMIT_EXCEEDED,
    TLS_CA_INTERNAL_ERROR
} TlsPublicCAResult;

typedef struct {
    size_t certificate_count;
    size_t bundle_bytes;
    char bundle_sha256[65];
} TlsPublicCAEvidence;

/*
 * Only the approved build can choose the CA bundle and its SHA-256 digest.
 * No runtime/user path, CA directory, default trust store or network lookup.
 * On success the caller owns *store. On failure it is NULL and evidence zeroed.
 */
TlsPublicCAResult tls_public_ca_store_load(
    X509_STORE **store, TlsPublicCAEvidence *evidence
);
const char *tls_public_ca_result_name(TlsPublicCAResult result);

#endif
