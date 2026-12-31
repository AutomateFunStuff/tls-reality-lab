/* Test executable only. All TLS traffic stays inside a BIO pair. */
#include "tls_public_ca_store.h"
#include <unistd.h>
#include <time.h>
#include "tls_public_tls_client.h"
#if TLS_LAB_ENABLE_PUBLIC_NATIVE != 0
#error "Public execution must remain disabled in this test"
#endif
#include "tls_public_certificate_evidence.h"
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <string.h>

#ifndef TLS_LAB_TEST_ROOT
#define TLS_LAB_TEST_ROOT ""
#endif
#ifndef TLS_LAB_TEST_INTERMEDIATE
#define TLS_LAB_TEST_INTERMEDIATE ""
#endif
#ifndef TLS_LAB_TEST_LEAF
#define TLS_LAB_TEST_LEAF ""
#endif
#ifndef TLS_LAB_TEST_LEAF_KEY
#define TLS_LAB_TEST_LEAF_KEY ""
#endif

static X509 *read_fixture(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) return NULL;
    X509 *cert = PEM_read_X509(file, NULL, NULL, NULL);
    fclose(file);
    return cert;
}

/* Real TLS handshake over an in-memory BIO pair, never a network socket.
 * Only the temporary fixture key is used by the local test server.
 */
int main(int argc, char **argv)
{
    if (argc != 4 || strcmp(argv[1], "93.184.216.34") != 0 ||
        (strcmp(argv[3], "X25519") != 0 && strcmp(argv[3], "X25519MLKEM768") != 0))
        return 2;
    TlsPublicDestination destination;
    if (!tls_public_destination_prepare(argv[1], argv[2], &destination)) return 2;
    const char *group = argv[3];
    const char *host = argv[2];
    int missing = strcmp(host, "missing.example.com") == 0;
    int expired = strcmp(host, "expired.example.com") == 0;
    int untrusted = strcmp(host, "untrusted.example.com") == 0;
    int wrong = strcmp(host, "wrong.example.com") == 0;
    int stall = strcmp(host, "stall.example.com") == 0;
    if (!missing && !expired && !untrusted && !wrong && !stall &&
        strcmp(host, "example.com") != 0) return 2;
    alarm(5);
    int result = 1;
    const char *failure = "FIXTURE_SETUP_FAILED";
    TlsPublicCAEvidence ca;
    X509_STORE *store = NULL;
    if (tls_public_ca_store_load(&store, &ca) != TLS_CA_OK) {
        fputs("CA_TRUST_FAILED\n", stderr);
        return 2;
    }
    if (untrusted) {
        X509_STORE_free(store);
        store = X509_STORE_new();
    }
    X509 *intermediate = read_fixture(TLS_LAB_TEST_INTERMEDIATE);
    X509 *leaf = read_fixture(TLS_LAB_TEST_LEAF);
    SSL_CTX *client_ctx = tls_public_tls_context(group, store);
    SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());

    SSL *client = NULL;
    SSL *server = NULL;
    BIO *client_bio = NULL, *server_bio = NULL;

    if (intermediate == NULL || leaf == NULL ||
        client_ctx == NULL || server_ctx == NULL || store == NULL ||
        SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(server_ctx, group) != 1 ||
        SSL_CTX_use_certificate(server_ctx, leaf) != 1 ||
        SSL_CTX_use_PrivateKey_file(server_ctx, TLS_LAB_TEST_LEAF_KEY, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1 ||
        (!missing && SSL_CTX_add1_chain_cert(server_ctx, intermediate) != 1)) goto cleanup;

    SSL_CTX_set_num_tickets(server_ctx, 0);
    client = tls_public_tls_session(client_ctx, &destination);
    server = SSL_new(server_ctx);
    if (client == NULL || server == NULL) goto cleanup;
    if (expired) {
        /* Move only the fixture verification clock beyond the two-day lifetime. */
        X509_VERIFY_PARAM_set_time(SSL_get0_param(client), time(NULL) + 4 * 86400);
    }
    if (BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) != 1) goto cleanup;
    SSL_set_bio(client, client_bio, client_bio);
    SSL_set_bio(server, server_bio, server_bio);
    client_bio = NULL;
    server_bio = NULL;
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);

    failure = "HANDSHAKE_NOT_CONFIRMED";
    for (int i = 0; i < 64; ++i) {
        if (!SSL_is_init_finished(client)) {
            ERR_clear_error();
            int status = SSL_do_handshake(client);
            if (status != 1) {
                int error = SSL_get_error(client, status);
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) goto cleanup;
            }
        }
        if (stall) { sleep(3); goto cleanup; }
        if (!SSL_is_init_finished(server)) {
            ERR_clear_error();
            int status = SSL_do_handshake(server);
            if (status != 1) {
                int error = SSL_get_error(server, status);
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) goto cleanup;
            }
        }
        if (SSL_is_init_finished(client) && SSL_is_init_finished(server)) break;
    }
    if (!SSL_is_init_finished(client) || !SSL_is_init_finished(server)) goto cleanup;
    failure = "EVIDENCE_REJECTED";
    TlsPublicHandshakeEvidence evidence;
    if (!tls_public_collect_session(client, group, &evidence) ||
        !tls_public_write_session_prefix(client, host, &evidence)) goto cleanup;
    if (printf(",\"source\":\"NATIVE_MEMORY_TLS_FIXTURE\","
        "\"network_scope\":\"OFFLINE_ONLY\","
        "\"hostname\":\"%s\",\"ip_address\":\"%s\",\"port\":443,"
        "\"requested_group\":\"%s\"", destination.hostname, argv[1], argv[3]) < 0) goto cleanup;
    if (printf(",\"handshake_completed\":true,\"session_reused\":false,"
        "\"certificate_verification\":\"VERIFIED\",\"hostname_verification\":\"VERIFIED\","
        "\"ca_bundle_sha256\":\"%s\",\"ca_certificate_count\":%zu,"
        "\"revocation_status\":\"NOT_ASSESSED\",\"client_authentication\":\"NOT_ASSESSED\","
        "\"overall_pqc_readiness\":\"NOT_ASSESSED\"}\n",
        ca.bundle_sha256, ca.certificate_count) < 0 || fflush(stdout) != 0) goto cleanup;
    result = 0;

cleanup:
    if (result && client != NULL) {
        long code = SSL_get_verify_result(client);
        if ((wrong && code == X509_V_ERR_HOSTNAME_MISMATCH) ||
            (expired && code == X509_V_ERR_CERT_HAS_EXPIRED) ||
            ((missing || untrusted) && code == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY)) {
            result = 2;
            failure = "CERTIFICATE_VERIFICATION_FAILED";
        }
    }
    BIO_free(client_bio);
    BIO_free(server_bio);
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server_ctx);
    X509_STORE_free(store);
    X509_free(leaf);
    X509_free(intermediate);

    if (result != 0) fprintf(stderr, "%s\n", failure);
    return result;
}
