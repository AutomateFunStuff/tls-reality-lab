/* Offline trust-loader integration harness. No public execution CLI. */
#include "tls_public_ca_store.h"
#include "tls_public_tls_client.h"

#include <stdio.h>
#include <string.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#ifndef TLS_LAB_TEST_LEAF
#define TLS_LAB_TEST_LEAF ""
#endif

#if TLS_LAB_ENABLE_PUBLIC_NATIVE != 0
#error "Offline trust harness must not enable public execution"
#endif

static int verify_fixture(X509_STORE *store, int wrong_hostname)
{
    FILE *file = fopen(TLS_LAB_TEST_LEAF, "rb");
    if (file == NULL) return -1;
    X509 *leaf = PEM_read_X509(file, NULL, NULL, NULL);
    fclose(file);
    if (leaf == NULL) return -1;
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    int result = -1;
    if (ctx != NULL && X509_STORE_CTX_init(ctx, store, leaf, NULL) == 1 &&
        X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER) == 1) {
        X509_VERIFY_PARAM *params = X509_STORE_CTX_get0_param(ctx);
        if (params != NULL) {
            X509_VERIFY_PARAM_set_hostflags(params, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                                                    X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
            if (X509_VERIFY_PARAM_set1_host(params,
                wrong_hostname ? "wrong.example.com" : "example.com", 0) == 1)
                result = X509_verify_cert(ctx);
        }
    }
    X509_STORE_CTX_free(ctx);
    X509_free(leaf);
    return result;
}

int main(int argc, char **argv)
{
    int verify = argc == 2 && strcmp(argv[1], "--verify-fixture") == 0;
    int wrong = argc == 2 && strcmp(argv[1], "--verify-wrong-host") == 0;
    if (argc != 1 && !verify && !wrong) {
        fputs("INVALID_ARGUMENT_COUNT\n", stderr);
        return 2;
    }

    X509_STORE *store = NULL;
    TlsPublicCAEvidence evidence;
    TlsPublicCAResult result = tls_public_ca_store_load(&store, &evidence);
    if (result != TLS_CA_OK) {
        if (store != NULL || evidence.certificate_count != 0 || evidence.bundle_bytes != 0 ||
            evidence.bundle_sha256[0] != '\0') return 1;
        fprintf(stderr, "%s\n", tls_public_ca_result_name(result));
        return 2;
    }

    /* Bind the loaded store to the same context implementation as Phase C.3B. */
    SSL_CTX *ctx = tls_public_tls_context("X25519", store);
    X509_STORE *actual = NULL;
    if (ctx == NULL || SSL_CTX_get0_verify_cert_store(ctx, &actual) != 1 || actual != store) {
        SSL_CTX_free(ctx);
        X509_STORE_free(store);
        fputs("CA_CONTEXT_BINDING_FAILED\n", stderr);
        return 1;
    }

    const char *verification = "NOT_ASSESSED";
    if (verify || wrong) {
        int checked = verify_fixture(store, wrong);
        if (checked < 0) {
            SSL_CTX_free(ctx);
            X509_STORE_free(store);
            fputs("FIXTURE_VERIFICATION_ERROR\n", stderr);
            return 1;
        }
        verification = checked == 1 ? "VERIFIED" : "REJECTED";
    }

    printf("{\"source\":\"NATIVE_CA_STORE\",\"network_scope\":\"OFFLINE_ONLY\","
           "\"public_execution\":\"DISABLED\",\"bundle_sha256\":\"%s\","
           "\"bundle_bytes\":%zu,\"certificate_count\":%zu,"
           "\"context_binding\":\"PASSED\",\"fixture_verification\":\"%s\"}\n",
           evidence.bundle_sha256, evidence.bundle_bytes, evidence.certificate_count, verification);
    SSL_CTX_free(ctx);
    X509_STORE_free(store);
    return 0;
}
