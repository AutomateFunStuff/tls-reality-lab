#ifndef TLS_PUBLIC_CERTIFICATE_EVIDENCE_H
#define TLS_PUBLIC_CERTIFICATE_EVIDENCE_H

#include <openssl/ssl.h>
#include "tls_public_tls_client.h"
#include <openssl/x509.h>

/*
 * Output bounded public certificate metadata only. All inputs are borrowed.
 * The stack-based entrypoint does not establish trust by itself.
 * A failure may leave partial stdout: the process must exit nonzero.
 */
int tls_public_write_certificate_chains(
    X509 *leaf, STACK_OF(X509) *peer, STACK_OF(X509) *verified
);

/* Future live integration: verified TLS 1.3 session, before SSL_free. */
int tls_public_write_ssl_certificate_chains(SSL *ssl, const char *hostname);

/* Emits a JSON object prefix. Caller must append binding fields and close it. */
int tls_public_write_session_prefix(SSL *, const char *, const TlsPublicHandshakeEvidence *);

#endif
