/* Offline fixture-chain harness. No TLS network connection. */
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
static int memory_handshake(int unified)
{
    int result = 1;
    X509 *root = read_fixture(TLS_LAB_TEST_ROOT);
    X509 *intermediate = read_fixture(TLS_LAB_TEST_INTERMEDIATE);
    X509 *leaf = read_fixture(TLS_LAB_TEST_LEAF);
    SSL_CTX *client_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX *server_ctx = SSL_CTX_new(TLS_server_method());
    X509_STORE *store = X509_STORE_new();
    SSL *client = NULL;
    SSL *server = NULL;
    BIO *client_bio = NULL, *server_bio = NULL;

    if (root == NULL || intermediate == NULL || leaf == NULL ||
        client_ctx == NULL || server_ctx == NULL || store == NULL ||
        X509_STORE_add_cert(store, root) != 1 ||
        SSL_CTX_set1_verify_cert_store(client_ctx, store) != 1 ||
        SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(client_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(server_ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set1_groups_list(client_ctx, "X25519") != 1 ||
        SSL_CTX_use_certificate(server_ctx, leaf) != 1 ||
        SSL_CTX_use_PrivateKey_file(server_ctx, TLS_LAB_TEST_LEAF_KEY, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(server_ctx) != 1 ||
        SSL_CTX_add1_chain_cert(server_ctx, intermediate) != 1) goto cleanup;

    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(client_ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_num_tickets(server_ctx, 0);
    client = SSL_new(client_ctx);
    server = SSL_new(server_ctx);
    if (client == NULL || server == NULL) goto cleanup;

    SSL_set_hostflags(client, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                             X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (SSL_set_tlsext_host_name(client, "example.com") != 1 ||
        SSL_set1_host(client, "example.com") != 1 ||
        BIO_new_bio_pair(&client_bio, 0, &server_bio, 0) != 1) goto cleanup;

    SSL_set_bio(client, client_bio, client_bio);
    SSL_set_bio(server, server_bio, server_bio);
    client_bio = NULL;
    server_bio = NULL;
    SSL_set_connect_state(client);
    SSL_set_accept_state(server);

    for (int i = 0; i < 64; ++i) {
        if (!SSL_is_init_finished(client)) {
            ERR_clear_error();
            int status = SSL_do_handshake(client);
            if (status != 1) {
                int error = SSL_get_error(client, status);
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) goto cleanup;
            }
        }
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
    if (unified) {
        TlsPublicHandshakeEvidence evidence;
        if (!tls_public_collect_session(client, "X25519", &evidence) ||
            !tls_public_write_session_prefix(client, "example.com", &evidence) ||
            puts(",\"network_scope\":\"OFFLINE_ONLY\"}") == EOF) goto cleanup;
    } else if (!tls_public_write_ssl_certificate_chains(client, "example.com")) goto cleanup;
    result = 0;

cleanup:
    BIO_free(client_bio);
    BIO_free(server_bio);
    SSL_free(client);
    SSL_free(server);
    SSL_CTX_free(client_ctx);
    SSL_CTX_free(server_ctx);
    X509_STORE_free(store);
    X509_free(leaf);
    X509_free(intermediate);
    X509_free(root);
    if (result != 0) fputs("MEMORY_HANDSHAKE_EVIDENCE_FAILED\n", stderr);
    return result;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fputs("INVALID_ARGUMENT_COUNT\n", stderr); return 2; }
    const char *mode = argv[1];
    if (strcmp(mode, "--memory-handshake") == 0) return memory_handshake(0);
    if (strcmp(mode, "--unified") == 0) return memory_handshake(1);
    if (strcmp(mode, "--unverified-ssl") == 0) {
        SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
        SSL *ssl = ctx == NULL ? NULL : SSL_new(ctx);
        int accepted = ssl != NULL && tls_public_write_ssl_certificate_chains(ssl, "example.com");
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        if (accepted) return 1;
        fputs("UNVERIFIED_SSL_REJECTED\n", stderr);
        return 2;
    }

    int duplicate = strcmp(mode, "--duplicate-peer") == 0;
    int swapped_peer = strcmp(mode, "--swapped-peer") == 0;
    int swapped_verified = strcmp(mode, "--swapped-verified") == 0;
    int oversized = strcmp(mode, "--oversized-peer") == 0;
    int wrong = strcmp(mode, "--wrong-host") == 0;
    int untrusted = strcmp(mode, "--untrusted") == 0;
    if (!(duplicate || swapped_peer || swapped_verified || oversized || wrong || untrusted ||
          strcmp(mode, "--valid") == 0)) {
        fputs("INVALID_MODE\n", stderr);
        return 2;
    }

    int result = 1;
    const char *error = "FIXTURE_SETUP_FAILED";
    X509 *root = read_fixture(TLS_LAB_TEST_ROOT);
    X509 *intermediate = read_fixture(TLS_LAB_TEST_INTERMEDIATE);
    X509 *leaf = read_fixture(TLS_LAB_TEST_LEAF);
    X509_STORE *store = X509_STORE_new();
    X509_STORE_CTX *ctx = X509_STORE_CTX_new();
    STACK_OF(X509) *untrusted_chain = sk_X509_new_null();
    STACK_OF(X509) *peer = sk_X509_new_null();
    STACK_OF(X509) *verified = NULL;
    STACK_OF(X509) *malformed = NULL;

    if (root == NULL || intermediate == NULL || leaf == NULL || store == NULL ||
        ctx == NULL || untrusted_chain == NULL || peer == NULL) goto cleanup;
    if ((!untrusted && X509_STORE_add_cert(store, root) != 1) ||
        !sk_X509_push(untrusted_chain, intermediate) ||
        X509_STORE_CTX_init(ctx, store, leaf, untrusted_chain) != 1 ||
        X509_STORE_CTX_set_purpose(ctx, X509_PURPOSE_SSL_SERVER) != 1) goto cleanup;

    X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(ctx);
    if (param == NULL) goto cleanup;
    X509_VERIFY_PARAM_set_hostflags(param,
        X509_CHECK_FLAG_NEVER_CHECK_SUBJECT | X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (X509_VERIFY_PARAM_set1_host(param, wrong ? "wrong.example.com" : "example.com", 0) != 1)
        goto cleanup;

    if (X509_verify_cert(ctx) != 1) {
        error = "FIXTURE_VERIFICATION_FAILED";
        result = 2;
        goto cleanup;
    }
    verified = X509_STORE_CTX_get1_chain(ctx);
    if (verified == NULL) goto cleanup;

    if (!sk_X509_push(peer, swapped_peer ? intermediate : leaf) ||
        !sk_X509_push(peer, swapped_peer ? leaf : intermediate)) goto cleanup;
    if (duplicate && !sk_X509_push(peer, intermediate)) goto cleanup;
    if (oversized)
        for (int i = 0; i < 10; ++i)
            if (!sk_X509_push(peer, intermediate)) goto cleanup;

    if (swapped_verified) {
        malformed = sk_X509_new_null();
        if (malformed == NULL || !sk_X509_push(malformed, root) ||
            !sk_X509_push(malformed, leaf)) goto cleanup;
    }
    if (!tls_public_write_certificate_chains(leaf, peer, swapped_verified ? malformed : verified)) {
        error = "CERTIFICATE_EVIDENCE_REJECTED";
        result = 2;
        goto cleanup;
    }
    result = 0;

cleanup:
    sk_X509_free(malformed);
    sk_X509_pop_free(verified, X509_free);
    sk_X509_free(peer);
    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted_chain);
    X509_STORE_free(store);
    X509_free(leaf);
    X509_free(intermediate);
    X509_free(root);
    if (result != 0) fprintf(stderr, "%s\n", error);
    return result;
}
