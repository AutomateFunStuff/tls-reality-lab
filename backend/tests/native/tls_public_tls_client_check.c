/* Offline compile/runtime/context check: deliberately no public probe CLI. */
#include "tls_public_tls_client.h"
#include "tls_public_destination_policy.h"

#include <stdio.h>
#include <string.h>
#include <openssl/x509v3.h>

#if TLS_LAB_ENABLE_PUBLIC_NATIVE != 0
#error "The offline test harness must always be built with public execution disabled"
#endif

static int safe_version(const char *s)
{
    if (s == NULL) return 0;
    for (size_t i = 0; i < 128; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\0') return i > 0;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '+'))
            return 0;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--runtime") == 0) {
        if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) return 1;
        const char *runtime = OpenSSL_version(OPENSSL_VERSION_STRING);
        if (!safe_version(runtime) || !safe_version(OPENSSL_VERSION_STR)) return 1;
        printf("{\"network_scope\":\"OFFLINE_ONLY\",\"public_execution\":\"DISABLED\","
               "\"header_version\":\"%s\",\"runtime_version\":\"%s\"}\n",
               OPENSSL_VERSION_STR, runtime);
        return 0;
    }

    if (argc != 4) {
        fputs("INVALID_ARGUMENT_COUNT\n", stderr);
        return 2;
    }
    TlsPublicDestination destination;
    if (!tls_public_destination_prepare(argv[1], argv[2], &destination)) {
        fputs("DESTINATION_POLICY_REJECTED\n", stderr);
        return 2;
    }
    if (!tls_public_group_approved(argv[3])) {
        fputs("GROUP_NOT_APPROVED\n", stderr);
        return 2;
    }

    /* Empty store only for context validation; it can never establish trust. */
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) return 1;
    X509_STORE *empty = X509_STORE_new();
    if (empty == NULL) return 1;
    SSL_CTX *ctx = tls_public_tls_context(argv[3], empty);
    if (ctx == NULL) {
        X509_STORE_free(empty);
        fputs("TLS_CONFIGURATION_FAILED\n", stderr);
        return 1;
    }

    TlsPublicHandshakeEvidence evidence;
    memset(&evidence, 0xff, sizeof(evidence));
    TlsPublicResult result = tls_public_tls_connect(argv[1], argv[2], argv[3], empty, &evidence);
    const unsigned char *bytes = (const unsigned char *)&evidence;
    int cleared = 1;
    for (size_t i = 0; i < sizeof(evidence); ++i)
        if (bytes[i] != 0) cleared = 0;

    SSL *ssl = tls_public_tls_session(ctx, &destination);
    X509_STORE *verify_store = NULL;
    X509_VERIFY_PARAM *params = ssl == NULL ? NULL : SSL_get0_param(ssl);
    const char *expected_host = params == NULL ? NULL : X509_VERIFY_PARAM_get0_host(params, 0);
    const char *sni = ssl == NULL ? NULL : SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    int ok = ssl != NULL && expected_host != NULL && sni != NULL &&
        strcmp(sni, destination.hostname) == 0 && strcmp(expected_host, destination.hostname) == 0 &&
        (X509_VERIFY_PARAM_get_hostflags(params) & X509_CHECK_FLAG_NEVER_CHECK_SUBJECT) != 0 &&
        (X509_VERIFY_PARAM_get_hostflags(params) & X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS) != 0 &&
        SSL_CTX_get0_verify_cert_store(ctx, &verify_store) == 1 && verify_store == empty &&
        result == TLS_PUBLIC_EXECUTION_DISABLED && cleared &&
        SSL_CTX_get_min_proto_version(ctx) == TLS1_3_VERSION &&
        SSL_CTX_get_max_proto_version(ctx) == TLS1_3_VERSION &&
        SSL_CTX_get_verify_mode(ctx) == SSL_VERIFY_PEER &&
        SSL_CTX_get_verify_callback(ctx) == NULL &&
        SSL_CTX_get_verify_depth(ctx) == TLS_PUBLIC_MAX_CHAIN - 2 &&
        SSL_CTX_get_max_cert_list(ctx) == 262144L &&
        SSL_CTX_get_session_cache_mode(ctx) == SSL_SESS_CACHE_OFF &&
        (SSL_CTX_get_options(ctx) & SSL_OP_NO_TICKET) != 0;
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    X509_STORE_free(empty);

    if (!ok) {
        fputs("UNEXPECTED_PUBLIC_TLS_POLICY\n", stderr);
        return 1;
    }
    puts("{\"source\":\"NATIVE_OPENSSL_CONTEXT\",\"network_scope\":\"OFFLINE_ONLY\","
         "\"public_execution\":\"DISABLED\",\"status\":\"CONFIGURATION_VALIDATED\","
         "\"handshake_completed\":false,\"certificate_verification\":\"NOT_ASSESSED\"}");
    return 0;
}
