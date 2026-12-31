/* Reuse the established offline certificate metadata serializer. */
#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#else
#define _POSIX_C_SOURCE 200809L
#endif

#define main tls_public_offline_certificate_entrypoint
#include "tls_certificate_probe.c"
#undef main

#include "tls_public_certificate_evidence.h"
#include <limits.h>
#include <openssl/x509_vfy.h>

#define PUBLIC_CHAIN_MAX 10

static void print_boolean(int value)
{
    printf("%s", value ? "true" : "false");
}

static int print_certificate_extensions(
    X509 *certificate
)
{
    int status = -1;

    BASIC_CONSTRAINTS *constraints =
        X509_get_ext_d2i(
            certificate,
            NID_basic_constraints,
            &status,
            NULL
        );

    if (constraints == NULL && status != -1) {
        return 0;
    }

    printf("{\"basic_constraints_present\":");

    print_boolean(constraints != NULL);

    printf(",\"basic_constraints_critical\":");

    if (constraints == NULL) {
        printf("null");
    } else {
        print_boolean(status == 1);
    }

    printf(",\"basic_constraints_ca\":");

    if (constraints == NULL) {
        printf("null");
    } else {
        print_boolean(constraints->ca);
    }

    printf(",\"path_length_constraint\":");

    if (
        constraints == NULL ||
        constraints->pathlen == NULL
    ) {

        printf("null");

    } else {

        int64_t path_length = 0;

        if (
            ASN1_INTEGER_get_int64(
                &path_length,
                constraints->pathlen
            ) != 1 ||
            path_length < 0 ||
            path_length > INT_MAX
        ) {

            BASIC_CONSTRAINTS_free(constraints);

            return 0;
        }

        printf("%d", (int)path_length);
    }

    BASIC_CONSTRAINTS_free(constraints);

    /*
     * X509_check_ca() is an OpenSSL
     * CA classification, not independent
     * proof of certificate trust.
     */

    printf(",\"openssl_ca_classification\":%d",
        X509_check_ca(certificate)
    );

    status = -1;

    ASN1_BIT_STRING *usage =
        X509_get_ext_d2i(
            certificate,
            NID_key_usage,
            &status,
            NULL
        );

    if (usage == NULL && status != -1) {
        return 0;
    }

    printf(",\"key_usage_present\":");

    print_boolean(usage != NULL);

    printf(",\"key_usage_critical\":");

    if (usage == NULL) {
        printf("null");
    } else {
        print_boolean(status == 1);
    }

    printf(",\"digital_signature\":");

    if (usage == NULL) {
        printf("null");
    } else {
        print_boolean(
            ASN1_BIT_STRING_get_bit(usage, 0)
        );
    }

    printf(",\"key_cert_sign\":");

    if (usage == NULL) {
        printf("null");
    } else {
        print_boolean(
            ASN1_BIT_STRING_get_bit(usage, 5)
        );
    }

    printf(",\"crl_sign\":");

    if (usage == NULL) {
        printf("null");
    } else {
        print_boolean(
            ASN1_BIT_STRING_get_bit(usage, 6)
        );
    }

    ASN1_BIT_STRING_free(usage);

    status = -1;

    EXTENDED_KEY_USAGE *extended_usage =
        X509_get_ext_d2i(
            certificate,
            NID_ext_key_usage,
            &status,
            NULL
        );

    if (
        extended_usage == NULL &&
        status != -1
    ) {
        return 0;
    }

    printf(",\"extended_key_usage_present\":");

    print_boolean(extended_usage != NULL);

    printf(",\"extended_key_usage_critical\":");

    if (extended_usage == NULL) {
        printf("null");
    } else {
        print_boolean(status == 1);
    }

    printf(",\"extended_key_usage_oids\":");

    if (extended_usage == NULL) {

        printf("null");

    } else {

        int count =
            sk_ASN1_OBJECT_num(extended_usage);

        if (count < 1 || count > 32) {

            EXTENDED_KEY_USAGE_free(
                extended_usage
            );

            return 0;
        }

        putchar('[');

        for (int i = 0; i < count; i++) {

            if (i > 0) {
                putchar(',');
            }

            if (!print_algorithm_oid(
                sk_ASN1_OBJECT_value(
                    extended_usage,
                    i
                )
            )) {

                EXTENDED_KEY_USAGE_free(
                    extended_usage
                );

                return 0;
            }
        }

        putchar(']');
    }

    EXTENDED_KEY_USAGE_free(extended_usage);

    putchar('}');

    return 1;
}


/* ==========================================
 * 5. Certificate Metadata Wrapper
 * ========================================== */


static int validate_public_chain(STACK_OF(X509) *chain, X509 *leaf)
{
    if (chain == NULL || leaf == NULL) return 0;
    int count = sk_X509_num(chain);
    if (count < 1 || count > PUBLIC_CHAIN_MAX) return 0;

    X509 *first = sk_X509_value(chain, 0);
    if (first == NULL || X509_cmp(first, leaf) != 0) return 0;

    unsigned char seen[PUBLIC_CHAIN_MAX][32];
    for (int i = 0; i < count; ++i) {
        X509 *certificate = sk_X509_value(chain, i);
        unsigned int n = 0;
        unsigned char fingerprint[EVP_MAX_MD_SIZE];
        if (certificate == NULL ||
            X509_digest(certificate, EVP_sha256(), fingerprint, &n) != 1 || n != 32)
            return 0;
        for (int j = 0; j < i; ++j)
            if (CRYPTO_memcmp(seen[j], fingerprint, 32) == 0) return 0;
        memcpy(seen[i], fingerprint, 32);
    }
    return 1;
}

static int write_record(X509 *certificate)
{
    if (certificate == NULL) return 0;
    printf("{\"certificate\":");
    if (!extract_metadata(certificate)) return 0;
    printf(",\"extensions\":");
    if (!print_certificate_extensions(certificate)) return 0;
    putchar('}');
    return 1;
}

static int write_chain(STACK_OF(X509) *chain)
{
    int count = sk_X509_num(chain);
    putchar('[');
    for (int i = 0; i < count; ++i) {
        if (i > 0) putchar(',');
        if (!write_record(sk_X509_value(chain, i))) return 0;
    }
    putchar(']');
    return 1;
}

int tls_public_write_certificate_chains(
    X509 *leaf, STACK_OF(X509) *peer, STACK_OF(X509) *verified
)
{
    /* Preflight both chains before emitting anything. */
    if (!validate_public_chain(peer, leaf) || !validate_public_chain(verified, leaf))
        return 0;

    printf("{\"source\":\"NATIVE_X509_CHAIN_METADATA\","
           "\"evidence_semantics\":\"CHAIN_METADATA_ONLY\","
           "\"peer_chain_length\":%d,\"verified_chain_length\":%d,"
           "\"leaf_certificate\":",
           sk_X509_num(peer), sk_X509_num(verified));

    if (!write_record(leaf)) return 0;
    printf(",\"peer_chain\":");
    if (!write_chain(peer)) return 0;
    printf(",\"verified_chain\":");
    if (!write_chain(verified)) return 0;
    printf("}\n");
    return fflush(stdout) == 0 && !ferror(stdout);
}

int tls_public_write_ssl_certificate_chains(SSL *ssl, const char *hostname)
{
    if (ssl == NULL || hostname == NULL || hostname[0] == '\0' ||
        SSL_is_init_finished(ssl) != 1 || SSL_session_reused(ssl) != 0 ||
        SSL_get_verify_result(ssl) != X509_V_OK ||
        !(SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER) ||
        strcmp(SSL_get_version(ssl), "TLSv1.3") != 0) return 0;

    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    X509 *leaf = SSL_get0_peer_certificate(ssl);
    const char *sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    const char *expected = param == NULL ? NULL : X509_VERIFY_PARAM_get0_host(param, 0);
    const unsigned int required_flags =
        X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;

    if (leaf == NULL || expected == NULL || sni == NULL ||
        strcmp(expected, hostname) != 0 || strcmp(sni, hostname) != 0 ||
        (X509_VERIFY_PARAM_get_hostflags(param) & required_flags) != required_flags ||
        X509_VERIFY_PARAM_get0_host(param, 1) != NULL ||
        X509_check_host(leaf, hostname, 0, required_flags, NULL) != 1) return 0;

    return tls_public_write_certificate_chains(
        leaf, SSL_get_peer_cert_chain(ssl), SSL_get0_verified_chain(ssl));
}

static int safe_identifier(const char *s)
{
    if (s == NULL) return 0;
    for (size_t i = 0; i < TLS_PUBLIC_IDENTIFIER_SIZE; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\0') return i != 0;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' ||
              c == '.' || c == '+')) return 0;
    }
    return 0;
}

int tls_public_write_session_prefix(
    SSL *ssl, const char *hostname, const TlsPublicHandshakeEvidence *session
)
{
    if (session == NULL || ssl == NULL) return 0;
    const TlsPublicHandshakeEvidence evidence = *session;
    const char *runtime = OpenSSL_version(OPENSSL_VERSION_STRING);
    if (!safe_identifier(runtime) || !evidence.handshake_completed ||
        !evidence.certificate_verified || !evidence.hostname_verified ||
        !safe_identifier(evidence.protocol) || !safe_identifier(evidence.cipher) ||
        !safe_identifier(evidence.group) || !safe_identifier(evidence.alternative_group) ||
        (evidence.peer_signature[0] != '\0' && !safe_identifier(evidence.peer_signature))) {
        return 0;
    }

    if (printf("{\"negotiated_protocol\":\"%s\",\"negotiated_cipher\":\"%s\","
        "\"openssl_runtime_version\":\"%s\","
        "\"negotiated_group_id\":%ld,\"group_id_namespace\":\"OPENSSL_NID\","
        "\"negotiated_group\":\"%s\",\"alternative_group_name\":\"%s\","
        "\"peer_signature_scheme\":",
        evidence.protocol, evidence.cipher, runtime, evidence.group_id,
        evidence.group, evidence.alternative_group) < 0) return 0;
    if (evidence.peer_signature[0] == '\0') {
        if (fputs("null", stdout) == EOF) return 0;
    } else if (printf("\"%s\"", evidence.peer_signature) < 0) return 0;

    if (printf(",\"peer_chain_length\":%d,\"verified_chain_length\":%d,"
               "\"certificate_evidence\":", evidence.peer_chain_length,
               evidence.verified_chain_length) < 0) return 0;
    return tls_public_write_ssl_certificate_chains(ssl, hostname);
}
