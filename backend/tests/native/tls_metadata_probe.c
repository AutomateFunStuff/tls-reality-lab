#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <limits.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <openssl/ssl.h>
#include <openssl/crypto.h>
#include <openssl/x509_vfy.h>

#define TEST_HOSTNAME "tls-lab.test"
#define PROBE_TIMEOUT 10

/*
 * Classical groups are enabled in every build.
 *
 * PQC groups require explicit compile-time
 * authorization through TLS_LAB_ENABLE_PQC.
 */

#ifndef TLS_LAB_ENABLE_PQC
#define TLS_LAB_ENABLE_PQC 0
#endif

#if TLS_LAB_ENABLE_PQC != 0 && TLS_LAB_ENABLE_PQC != 1
#error "TLS_LAB_ENABLE_PQC must be 0 or 1"
#endif

static const char *const approved_groups[] = {

    /* Classical ECDHE groups. */

    "X25519",
    "secp256r1",
    "X448",
    "secp384r1",
    "secp521r1",

    /* Classical FFDHE groups. */

    "ffdhe2048",
    "ffdhe3072",

#if TLS_LAB_ENABLE_PQC

    /* Hybrid ECDHE + ML-KEM groups. */

    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",

    /* Standalone ML-KEM groups. */

    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",

#endif

};

static int group_is_approved(const char *group)
{
    if (group == NULL) {
        return 0;
    }

    size_t count = sizeof(approved_groups)
                 / sizeof(approved_groups[0]);

    for (size_t i = 0; i < count; i++) {

        if (strcmp(group, approved_groups[i]) == 0) {
            return 1;
        }
    }

    return 0;
}

/*
 * Only bounded algorithm identifiers
 * may be exported.
 */

static int safe_identifier(const char *value)
{
    if (value == NULL) {
        return 0;
    }

    size_t length = strnlen(value, 129);

    if (length == 0 || length > 128) {
        return 0;
    }

    for (size_t i = 0; i < length; i++) {

        unsigned char c = (unsigned char)value[i];

        if (!(
            (c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') ||
            c == '_' ||
            c == '-' ||
            c == '.' ||
            c == '+'
        )) {
            return 0;
        }
    }

    return 1;
}

static void print_identifier(const char *value)
{
    if (safe_identifier(value)) {

        printf("\"%s\"", value);

    } else {

        printf("null");
    }
}

static int parse_port(const char *value)
{
    char *end = NULL;

    if (value == NULL || *value == '\0') {
        return -1;
    }

    for (const char *p = value; *p; p++) {

        if (*p < '0' || *p > '9') {
            return -1;
        }
    }

    errno = 0;

    long port = strtol(value, &end, 10);

    if (
        errno != 0 ||
        end == value ||
        *end != '\0' ||
        port < 1024 ||
        port > 65535
    ) {
        return -1;
    }

    return (int)port;
}

int main(int argc, char **argv)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;

    int socket_fd = -1;
    int exit_code = 1;

    const char *error_code = "INITIALIZATION_FAILED";

    /*
     * Arguments:
     *
     * 1. Local port
     * 2. Temporary test CA certificate
     * 3. Approved TLS group
     */

    if (argc != 4) {

        fprintf(stderr, "INVALID_ARGUMENT_COUNT\n");

        return 2;
    }

    int port = parse_port(argv[1]);

    const char *ca_file = argv[2];
    const char *requested_group = argv[3];

    if (port < 0) {

        fprintf(stderr, "INVALID_PORT\n");

        return 2;
    }

    if (!group_is_approved(requested_group)) {

        fprintf(stderr, "GROUP_NOT_APPROVED\n");

        return 2;
    }

    if (ca_file[0] != '/') {

        fprintf(stderr, "INVALID_CA_PATH\n");

        return 2;
    }

    signal(SIGPIPE, SIG_IGN);

    /*
     * Process-level timeout.
     * Python also enforces an external timeout.
     */

    alarm(PROBE_TIMEOUT);

    if (
        OPENSSL_init_ssl(
            OPENSSL_INIT_NO_LOAD_CONFIG,
            NULL
        ) != 1
    ) {
        goto cleanup;
    }

    ctx = SSL_CTX_new(TLS_client_method());

    if (ctx == NULL) {
        goto cleanup;
    }

    error_code = "TLS_CONFIGURATION_FAILED";

    if (
        SSL_CTX_set_min_proto_version(
            ctx,
            TLS1_3_VERSION
        ) != 1 ||
        SSL_CTX_set_max_proto_version(
            ctx,
            TLS1_3_VERSION
        ) != 1
    ) {
        goto cleanup;
    }

    SSL_CTX_set_verify(
        ctx,
        SSL_VERIFY_PEER,
        NULL
    );

    SSL_CTX_set_options(
        ctx,
        SSL_OP_NO_TICKET
    );

    SSL_CTX_set_session_cache_mode(
        ctx,
        SSL_SESS_CACHE_OFF
    );

    error_code = "CA_CONFIGURATION_FAILED";

    if (
        SSL_CTX_load_verify_locations(
            ctx,
            ca_file,
            NULL
        ) != 1
    ) {
        goto cleanup;
    }

    error_code = "GROUP_CONFIGURATION_FAILED";

    if (
        SSL_CTX_set1_groups_list(
            ctx,
            requested_group
        ) != 1
    ) {
        goto cleanup;
    }

    error_code = "SOCKET_CONFIGURATION_FAILED";

    socket_fd = socket(
        AF_INET,
        SOCK_STREAM,
        0
    );

    if (socket_fd < 0) {
        goto cleanup;
    }

    struct timeval timeout = {
        .tv_sec = PROBE_TIMEOUT,
        .tv_usec = 0
    };

    if (
        setsockopt(
            socket_fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &timeout,
            sizeof(timeout)
        ) != 0 ||
        setsockopt(
            socket_fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &timeout,
            sizeof(timeout)
        ) != 0
    ) {
        goto cleanup;
    }

    struct sockaddr_in address;

    memset(&address, 0, sizeof(address));

    address.sin_family = AF_INET;

    address.sin_port = htons(
        (unsigned short)port
    );

    /*
     * Hardcoded loopback destination.
     * No DNS resolution.
     * No arbitrary remote destinations.
     */

    address.sin_addr.s_addr = htonl(
        INADDR_LOOPBACK
    );

    error_code = "CONNECTION_FAILED";

    if (
        connect(
            socket_fd,
            (struct sockaddr *)&address,
            sizeof(address)
        ) != 0
    ) {
        goto cleanup;
    }

    error_code = "SSL_CONFIGURATION_FAILED";

    ssl = SSL_new(ctx);

    if (ssl == NULL) {
        goto cleanup;
    }

    if (
        SSL_set_fd(
            ssl,
            socket_fd
        ) != 1 ||
        SSL_set_tlsext_host_name(
            ssl,
            TEST_HOSTNAME
        ) != 1 ||
        SSL_set1_host(
            ssl,
            TEST_HOSTNAME
        ) != 1
    ) {
        goto cleanup;
    }

    error_code = "HANDSHAKE_NOT_CONFIRMED";

    if (SSL_connect(ssl) != 1) {

        if (
            SSL_get_verify_result(ssl)
            != X509_V_OK
        ) {
            error_code =
                "CERTIFICATE_VERIFICATION_FAILED";
        }

        goto cleanup;
    }

    if (
        SSL_get_verify_result(ssl)
        != X509_V_OK
    ) {

        error_code =
            "CERTIFICATE_VERIFICATION_FAILED";

        goto cleanup;
    }

    if (SSL_get0_peer_certificate(ssl) == NULL) {

        error_code = "PEER_CERTIFICATE_MISSING";

        goto cleanup;
    }

    /*
     * Read negotiated metadata directly
     * from the established TLS connection.
     */

    long group_id = SSL_get_negotiated_group(ssl);

    const char *group_name = NULL;

    if (group_id > 0 && group_id <= INT_MAX) {

        group_name = SSL_group_to_name(
            ssl,
            (int)group_id
        );
    }

    const char *alternative_group_name =
        SSL_get0_group_name(ssl);

    const SSL_CIPHER *cipher =
        SSL_get_current_cipher(ssl);

    const char *cipher_name = NULL;

    if (cipher != NULL) {

        cipher_name = SSL_CIPHER_get_name(
            cipher
        );
    }

    /*
     * Metadata-only output.
     *
     * No application data.
     * No session secret access.
     * No key logging.
     * No session serialization.
     */

    printf("{");

    printf("\"source\":\"NATIVE_OPENSSL_API\",");

    printf("\"network_scope\":\"LOOPBACK_ONLY\",");

    printf("\"requested_group\":");

    print_identifier(requested_group);

    printf(",\"negotiated_protocol\":");

    print_identifier(
        SSL_get_version(ssl)
    );

    printf(",\"negotiated_cipher\":");

    print_identifier(cipher_name);

    printf(
        ",\"negotiated_group_id\":%ld",
        group_id
    );

    printf(",\"negotiated_group\":");

    print_identifier(group_name);

    printf(",\"alternative_group_name\":");

    print_identifier(
        alternative_group_name
    );

    printf(
        ",\"certificate_verification\":\"VERIFIED\""
    );

#if TLS_LAB_ENABLE_PQC

    printf(",\"build_policy\":\"PQC_ENABLED\"");

    printf(",\"openssl_runtime_version\":");

    print_identifier(
        OpenSSL_version(OPENSSL_VERSION_STRING)
    );

#endif

    printf("}\n");

    exit_code = 0;

cleanup:

    if (ssl != NULL) {

        SSL_free(ssl);
    }

    if (socket_fd >= 0) {

        close(socket_fd);
    }

    if (ctx != NULL) {

        SSL_CTX_free(ctx);
    }

    alarm(0);

    if (exit_code != 0) {

        fprintf(stderr, "%s\n", error_code);
    }

    return exit_code;
}
