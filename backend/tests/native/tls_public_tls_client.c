#define _POSIX_C_SOURCE 200809L

#include "tls_public_tls_client.h"
#include "tls_public_destination_policy.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or newer headers required"
#endif

static const char *const approved_groups[] = {
    "X25519", "secp256r1", "X448", "secp384r1", "secp521r1",
    "ffdhe2048", "ffdhe3072", "X25519MLKEM768",
    "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
    "MLKEM512", "MLKEM768", "MLKEM1024"
};

static const char *const approved_ciphers[] = {
    "TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256",
    "TLS_CHACHA20_POLY1305_SHA256"
};

static int equals_one(const char *value, const char *const *items, size_t count)
{
    if (value == NULL) return 0;
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(value, items[i]) == 0) return 1;
    }
    return 0;
}

int tls_public_group_approved(const char *group)
{
    return equals_one(group, approved_groups,
        sizeof(approved_groups) / sizeof(approved_groups[0]));
}

SSL_CTX *tls_public_tls_context(const char *group, X509_STORE *trust_store)
{
    if (!tls_public_group_approved(group) || trust_store == NULL ||
        OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1 ||
        OpenSSL_version_num() < 0x30500000L) return NULL;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) return NULL;

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_ciphersuites(ctx,
            "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256") != 1 ||
        SSL_CTX_set1_groups_list(ctx, group) != 1 ||
        SSL_CTX_set1_verify_cert_store(ctx, trust_store) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify_depth(ctx, TLS_PUBLIC_MAX_CHAIN - 2);
    SSL_CTX_set_security_level(ctx, 2);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_max_cert_list(ctx, 262144L);
    SSL_CTX_set_post_handshake_auth(ctx, 0);

    return ctx;
}

SSL *tls_public_tls_session(SSL_CTX *ctx, const TlsPublicDestination *destination)
{
    if (ctx == NULL || destination == NULL) return NULL;
    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) return NULL;
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                          X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (SSL_set_tlsext_host_name(ssl, destination->hostname) != 1 ||
        SSL_set1_host(ssl, destination->hostname) != 1) {
        SSL_free(ssl);
        return NULL;
    }
    return ssl;
}

static int64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* 1 = ready, 0 = deadline, -1 = failure */
static int wait_socket(int fd, short events, int64_t deadline)
{
    for (;;) {
        int64_t now = monotonic_ms();
        if (now < 0) return -1;
        if (now >= deadline) return 0;
        int64_t remaining = deadline - now;
        struct pollfd item = { .fd = fd, .events = events, .revents = 0 };
        int result = poll(&item, 1, remaining > INT_MAX ? INT_MAX : (int)remaining);
        if (result == 0) return 0;
        if (result < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (item.revents & POLLNVAL) return -1;
        if (item.revents & (events | POLLERR | POLLHUP)) return 1;
    }
}

static int ascii_equal_fold(const char *left, const char *right)
{
    if (left == NULL || right == NULL) return 0;
    while (*left && *right) {
        unsigned char a = (unsigned char)*left++;
        unsigned char b = (unsigned char)*right++;
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + 'a' - 'A');
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 'a' - 'A');
        if (a != b) return 0;
    }
    return *left == *right;
}

static int group_matches(const char *actual, const char *requested)
{
    if (ascii_equal_fold(actual, requested)) return 1;
    if (strcmp(requested, "secp256r1") == 0)
        return ascii_equal_fold(actual, "prime256v1") || ascii_equal_fold(actual, "P-256");
    if (strcmp(requested, "secp384r1") == 0)
        return ascii_equal_fold(actual, "P-384");
    if (strcmp(requested, "secp521r1") == 0)
        return ascii_equal_fold(actual, "P-521");
    return 0;
}

static int copy_identifier(char *out, const char *value)
{
    if (value == NULL) return 0;
    size_t i = 0;
    for (; i < TLS_PUBLIC_IDENTIFIER_SIZE; ++i) {
        unsigned char c = (unsigned char)value[i];
        if (c == '\0') {
            if (i == 0) return 0;
            memcpy(out, value, i + 1);
            return 1;
        }
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' ||
              c == '.' || c == '+')) return 0;
    }
    return 0;
}

int tls_public_collect_session(SSL *ssl, const char *requested, TlsPublicHandshakeEvidence *out)
{
    if (out == NULL || ssl == NULL || !tls_public_group_approved(requested)) return 0;
    memset(out, 0, sizeof(*out));
    if (!SSL_is_init_finished(ssl) || SSL_session_reused(ssl) ||
        SSL_get_verify_result(ssl) != X509_V_OK ||
        !(SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER) ||
        strcmp(SSL_get_version(ssl), "TLSv1.3") != 0) return 0;

    X509 *leaf = SSL_get0_peer_certificate(ssl);
    STACK_OF(X509) *peer = SSL_get_peer_cert_chain(ssl);
    STACK_OF(X509) *verified = SSL_get0_verified_chain(ssl);
    if (leaf == NULL || peer == NULL || verified == NULL) return 0;

    int peer_count = sk_X509_num(peer);
    int verified_count = sk_X509_num(verified);
    if (peer_count < 1 || peer_count > TLS_PUBLIC_MAX_CHAIN ||
        verified_count < 1 || verified_count > TLS_PUBLIC_MAX_CHAIN ||
        sk_X509_value(peer, 0) == NULL || sk_X509_value(verified, 0) == NULL ||
        X509_cmp(leaf, sk_X509_value(peer, 0)) != 0 ||
        X509_cmp(leaf, sk_X509_value(verified, 0)) != 0) return 0;

    long id = SSL_get_negotiated_group(ssl);
    if (id <= 0 || id > INT_MAX) return 0;
    const char *group = SSL_group_to_name(ssl, (int)id);
    const char *alternative = SSL_get0_group_name(ssl);
    const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
    const char *cipher_name = cipher == NULL ? NULL : SSL_CIPHER_get_name(cipher);

    if (!group_matches(group, requested) || !group_matches(alternative, requested) ||
        !equals_one(cipher_name, approved_ciphers, sizeof(approved_ciphers) / sizeof(approved_ciphers[0])) ||
        !copy_identifier(out->protocol, SSL_get_version(ssl)) ||
        !copy_identifier(out->cipher, cipher_name) ||
        !copy_identifier(out->group, group) ||
        !copy_identifier(out->alternative_group, alternative)) return 0;

    const char *signature = NULL;
    if (SSL_get0_peer_signature_name(ssl, &signature) == 1 && signature != NULL) {
        if (!copy_identifier(out->peer_signature, signature)) return 0;
    }
    out->group_id = id;
    out->peer_chain_length = peer_count;
    out->verified_chain_length = verified_count;
    out->handshake_completed = 1;
    out->certificate_verified = 1;
    out->hostname_verified = 1;
    return 1;
}

TlsPublicResult tls_public_tls_connect(
    const char *numeric_ip, const char *hostname, const char *group,
    X509_STORE *trust_store, TlsPublicHandshakeEvidence *evidence
)
{
    return tls_public_tls_connect_observed(numeric_ip, hostname, group, trust_store, evidence, NULL);
}

TlsPublicResult tls_public_tls_connect_observed(
    const char *numeric_ip, const char *hostname, const char *group,
    X509_STORE *trust_store, TlsPublicHandshakeEvidence *evidence, TlsPublicObserver observer
)
{
    if (evidence == NULL) return TLS_PUBLIC_CONFIGURATION_FAILED;
    memset(evidence, 0, sizeof(*evidence));

    /* Default-off: returns before any DNS, socket or TLS operation. */
    if (!TLS_LAB_ENABLE_PUBLIC_NATIVE) return TLS_PUBLIC_EXECUTION_DISABLED;

    TlsPublicDestination destination;
    if (!tls_public_destination_prepare(numeric_ip, hostname, &destination))
        return TLS_PUBLIC_DESTINATION_REJECTED;
    if (!tls_public_group_approved(group)) return TLS_PUBLIC_GROUP_REJECTED;

    struct sigaction sigpipe;
    if (sigaction(SIGPIPE, NULL, &sigpipe) != 0 || sigpipe.sa_handler != SIG_IGN)
        return TLS_PUBLIC_CONFIGURATION_FAILED;

    int64_t started = monotonic_ms();
    if (started < 0) return TLS_PUBLIC_CONFIGURATION_FAILED;
    int64_t deadline = started + TLS_PUBLIC_TIMEOUT_MS;
    TlsPublicResult result = TLS_PUBLIC_CONFIGURATION_FAILED;
    int fd = -1;
    SSL_CTX *ctx = tls_public_tls_context(group, trust_store);
    SSL *ssl = NULL;
    if (ctx == NULL) goto cleanup;

    ssl = tls_public_tls_session(ctx, &destination);
    if (ssl == NULL) goto cleanup;

    int64_t now = monotonic_ms();
    if (now < 0 || now >= deadline) {
        result = TLS_PUBLIC_DEADLINE_EXCEEDED;
        goto cleanup;
    }

    result = TLS_PUBLIC_CONNECTION_FAILED;
    fd = socket(destination.address.ss_family, SOCK_STREAM, 0);
    if (fd < 0) goto cleanup;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) goto cleanup;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) goto cleanup;

    if (connect(fd, (const struct sockaddr *)&destination.address,
                destination.address_length) != 0) {
        if (errno != EINPROGRESS) goto cleanup;
        int ready = wait_socket(fd, POLLOUT, deadline);
        if (ready == 0) { result = TLS_PUBLIC_DEADLINE_EXCEEDED; goto cleanup; }
        if (ready < 0) goto cleanup;
        int error = 0;
        socklen_t size = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error != 0)
            goto cleanup;
    }

    result = TLS_PUBLIC_CONFIGURATION_FAILED;
    if (SSL_set_fd(ssl, fd) != 1) goto cleanup;

    for (;;) {
        now = monotonic_ms();
        if (now < 0 || now >= deadline) {
            result = TLS_PUBLIC_DEADLINE_EXCEEDED;
            goto cleanup;
        }
        ERR_clear_error();
        int status = SSL_connect(ssl);
        if (status == 1) break;
        int error = SSL_get_error(ssl, status);
        if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
            result = SSL_get_verify_result(ssl) == X509_V_OK ?
                TLS_PUBLIC_HANDSHAKE_FAILED : TLS_PUBLIC_VERIFICATION_FAILED;
            goto cleanup;
        }
        int ready = wait_socket(fd, error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, deadline);
        if (ready <= 0) {
            result = ready == 0 ? TLS_PUBLIC_DEADLINE_EXCEEDED : TLS_PUBLIC_HANDSHAKE_FAILED;
            goto cleanup;
        }
    }

    now = monotonic_ms();
    if (now < 0 || now >= deadline) {
        result = TLS_PUBLIC_DEADLINE_EXCEEDED;
        goto cleanup;
    }
    if (!tls_public_collect_session(ssl, group, evidence) ||
        (observer != NULL && !observer(ssl, destination.hostname, evidence))) {
        result = TLS_PUBLIC_EVIDENCE_FAILED;
        goto cleanup;
    }
    now = monotonic_ms();
    if (now < 0 || now >= deadline) {
        result = TLS_PUBLIC_DEADLINE_EXCEEDED;
        goto cleanup;
    }
    result = TLS_PUBLIC_OK;

cleanup:
    /* No SSL_read, SSL_write, key logging or application-data exchange. */
    SSL_free(ssl);
    if (fd >= 0) close(fd);
    SSL_CTX_free(ctx);
    if (result != TLS_PUBLIC_OK) memset(evidence, 0, sizeof(*evidence));
    return result;
}
