/*
 * TLS Reality Lab
 * Native TLS Authentication and Chain Probe
 *
 * Laboratory use only.
 * Network scope: IPv4 loopback.
 */

#define main certificate_probe_entrypoint
#include "tls_certificate_probe.c"
#undef main

#include <errno.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#define TEST_HOSTNAME "tls-lab.test"
#define MAX_CHAIN_CERTIFICATES 10
#define MAX_IDENTIFIER_LENGTH 128


/* ==========================================
 * 1. Approved TLS Groups
 * ========================================== */

static const char *const approved_groups[] = {

    "X25519",
    "secp256r1",
    "X448",
    "secp384r1",
    "secp521r1",
    "ffdhe2048",
    "ffdhe3072",

    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",

    "MLKEM512",
    "MLKEM768",
    "MLKEM1024"
};


static int group_is_approved(const char *group)
{
    if (group == NULL) {
        return 0;
    }

    size_t count =
        sizeof(approved_groups) /
        sizeof(approved_groups[0]);

    for (size_t i = 0; i < count; i++) {

        if (strcmp(group, approved_groups[i]) == 0) {
            return 1;
        }
    }

    return 0;
}


/* ==========================================
 * 2. Restricted Metadata Identifiers
 * ========================================== */

static int safe_identifier(const char *value)
{
    if (value == NULL) {
        return 0;
    }

    size_t length = strnlen(
        value,
        MAX_IDENTIFIER_LENGTH + 1
    );

    if (
        length == 0 ||
        length > MAX_IDENTIFIER_LENGTH
    ) {
        return 0;
    }

    for (size_t i = 0; i < length; i++) {

        unsigned char c =
            (unsigned char)value[i];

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
        print_string(value);
    } else {
        printf("null");
    }
}


static void print_boolean(int value)
{
    printf("%s", value ? "true" : "false");
}


/* ==========================================
 * 3. Restricted Port Validation
 * ========================================== */

static int parse_port(const char *value)
{
    if (value == NULL) {
        return -1;
    }

    size_t length = strlen(value);

    if (length == 0 || length > 5) {
        return -1;
    }

    for (size_t i = 0; i < length; i++) {

        if (value[i] < '0' || value[i] > '9') {
            return -1;
        }
    }

    char *end = NULL;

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


/* ==========================================
 * 4. X509 Extension Evidence
 * ========================================== */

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

static int print_certificate_record(
    X509 *certificate
)
{
    if (certificate == NULL) {
        return 0;
    }

    printf("{\"certificate\":");

    /*
     * Reuse the existing 15-field
     * X509 metadata serializer.
     *
     * Its trailing newline is legal
     * JSON whitespace.
     */

    if (!extract_metadata(certificate)) {
        return 0;
    }

    printf(",\"extensions\":");

    if (!print_certificate_extensions(
        certificate
    )) {
        return 0;
    }

    putchar('}');

    return 1;
}


/* ==========================================
 * 6. Certificate Chain Serialization
 * ========================================== */

static int validate_chain(
    STACK_OF(X509) *chain,
    X509 *leaf
)
{
    if (chain == NULL || leaf == NULL) {
        return 0;
    }

    int count = sk_X509_num(chain);

    if (
        count < 1 ||
        count > MAX_CHAIN_CERTIFICATES
    ) {
        return 0;
    }

    X509 *first = sk_X509_value(chain, 0);

    if (
        first == NULL ||
        X509_cmp(first, leaf) != 0
    ) {
        return 0;
    }

    for (int i = 0; i < count; i++) {

        if (sk_X509_value(chain, i) == NULL) {
            return 0;
        }
    }

    return 1;
}


static int print_certificate_chain(
    STACK_OF(X509) *chain
)
{
    int count = sk_X509_num(chain);

    if (
        count < 1 ||
        count > MAX_CHAIN_CERTIFICATES
    ) {
        return 0;
    }

    putchar('[');

    for (int i = 0; i < count; i++) {

        if (i > 0) {
            putchar(',');
        }

        if (!print_certificate_record(
            sk_X509_value(chain, i)
        )) {
            return 0;
        }
    }

    putchar(']');

    return 1;
}


/* ==========================================
 * 7. Restricted Loopback TLS Client
 * ========================================== */

int main(int argc, char **argv)
{
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    X509 *trust_anchor = NULL;

    int socket_fd = -1;
    int exit_code = 1;

    const char *error_code =
        "INITIALIZATION_FAILED";

    /*
     * Arguments:
     * 1. Loopback port
     * 2. Single public CA certificate
     * 3. Approved TLS group
     */

    if (argc != 4) {

        fprintf(stderr,
            "INVALID_ARGUMENT_COUNT\n"
        );

        return 2;
    }

    int port = parse_port(argv[1]);

    const char *ca_file = argv[2];

    const char *requested_group = argv[3];

    if (port < 0) {

        fprintf(stderr, "INVALID_PORT\n");

        return 2;
    }

    if (ca_file[0] != '/') {

        fprintf(stderr, "INVALID_CA_PATH\n");

        return 2;
    }

    if (!group_is_approved(requested_group)) {

        fprintf(stderr, "GROUP_NOT_APPROVED\n");

        return 2;
    }

    signal(SIGPIPE, SIG_IGN);

    alarm(PROBE_TIMEOUT);

    if (OPENSSL_init_ssl(
        OPENSSL_INIT_NO_LOAD_CONFIG,
        NULL
    ) != 1) {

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

    SSL_CTX_set_verify_depth(
        ctx,
        MAX_CHAIN_CERTIFICATES - 2
    );

    SSL_CTX_set_options(
        ctx,
        SSL_OP_NO_TICKET
    );

    SSL_CTX_set_session_cache_mode(
        ctx,
        SSL_SESS_CACHE_OFF
    );

    /*
     * Load one bounded public certificate.
     * Do not load system trust directories.
     */

    error_code = "CA_CONFIGURATION_FAILED";

    trust_anchor = load_certificate(ca_file);

    if (trust_anchor == NULL) {
        goto cleanup;
    }

    X509_STORE *store =
        SSL_CTX_get_cert_store(ctx);

    if (
        store == NULL ||
        X509_STORE_add_cert(
            store,
            trust_anchor
        ) != 1
    ) {

        goto cleanup;
    }

    error_code = "GROUP_CONFIGURATION_FAILED";

    if (SSL_CTX_set1_groups_list(
        ctx,
        requested_group
    ) != 1) {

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

    address.sin_port =
        htons((unsigned short)port);

    address.sin_addr.s_addr =
        htonl(INADDR_LOOPBACK);

    error_code = "CONNECTION_FAILED";

    if (connect(
        socket_fd,
        (struct sockaddr *)&address,
        sizeof(address)
    ) != 0) {

        goto cleanup;
    }

    error_code = "SSL_CONFIGURATION_FAILED";

    ssl = SSL_new(ctx);

    if (ssl == NULL) {
        goto cleanup;
    }

    SSL_set_hostflags(
        ssl,
        X509_CHECK_FLAG_NEVER_CHECK_SUBJECT
    );

    if (
        SSL_set_fd(ssl, socket_fd) != 1 ||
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

    /* ======================================
     * 8. Execute and Verify TLS Handshake
     * ====================================== */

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

    if (SSL_is_init_finished(ssl) != 1) {
        goto cleanup;
    }

    error_code =
        "CERTIFICATE_VERIFICATION_FAILED";

    if (
        !(SSL_get_verify_mode(ssl)
            & SSL_VERIFY_PEER) ||
        SSL_get_verify_result(ssl)
            != X509_V_OK
    ) {

        goto cleanup;
    }

    error_code = "RESUMED_SESSION_REJECTED";

    if (SSL_session_reused(ssl) != 0) {
        goto cleanup;
    }

    error_code = "PROTOCOL_MISMATCH";

    if (
        strcmp(
            SSL_get_version(ssl),
            "TLSv1.3"
        ) != 0
    ) {

        goto cleanup;
    }

    /* ======================================
     * 9. Same-Handshake Authentication
     * ====================================== */

    error_code = "PEER_CERTIFICATE_MISSING";

    X509 *leaf =
        SSL_get0_peer_certificate(ssl);

    if (leaf == NULL) {
        goto cleanup;
    }

    const char *peer_signature = NULL;

    if (
        SSL_get0_peer_signature_name(
            ssl,
            &peer_signature
        ) != 1 ||
        !safe_identifier(peer_signature)
    ) {

        peer_signature = NULL;
    }

    error_code = "GROUP_EVIDENCE_UNAVAILABLE";

    long group_id =
        SSL_get_negotiated_group(ssl);

    if (group_id <= 0 || group_id > INT_MAX) {
        goto cleanup;
    }

    const char *group_name =
        SSL_group_to_name(
            ssl,
            (int)group_id
        );

    const char *alternative_group =
        SSL_get0_group_name(ssl);

    if (
        !safe_identifier(group_name) ||
        !safe_identifier(alternative_group)
    ) {

        goto cleanup;
    }

    error_code = "CIPHER_EVIDENCE_UNAVAILABLE";

    const SSL_CIPHER *cipher =
        SSL_get_current_cipher(ssl);

    if (cipher == NULL) {
        goto cleanup;
    }

    const char *cipher_name =
        SSL_CIPHER_get_name(cipher);

    if (!safe_identifier(cipher_name)) {
        goto cleanup;
    }

    /* ======================================
     * 10. Peer and Verified Chains
     * ====================================== */

    STACK_OF(X509) *peer_chain =
        SSL_get_peer_cert_chain(ssl);

    STACK_OF(X509) *verified_chain =
        SSL_get0_verified_chain(ssl);

    error_code = "INVALID_PEER_CHAIN";

    if (!validate_chain(peer_chain, leaf)) {
        goto cleanup;
    }

    error_code = "INVALID_VERIFIED_CHAIN";

    if (!validate_chain(verified_chain, leaf)) {
        goto cleanup;
    }

    int peer_count =
        sk_X509_num(peer_chain);

    int verified_count =
        sk_X509_num(verified_chain);

    X509 *verified_anchor =
        sk_X509_value(
            verified_chain,
            verified_count - 1
        );

    error_code = "TRUST_ANCHOR_MISMATCH";

    if (
        verified_anchor == NULL ||
        X509_cmp(
            verified_anchor,
            trust_anchor
        ) != 0
    ) {

        goto cleanup;
    }

    /* ======================================
     * 11. Metadata-Only JSON Output
     * ====================================== */

    error_code = "METADATA_EXTRACTION_FAILED";

    printf("{");

    printf(
        "\"source\":"
        "\"NATIVE_OPENSSL_AUTHENTICATION_API\""
    );

    printf(
        ",\"network_scope\":\"LOOPBACK_ONLY\""
    );

    printf(",\"openssl_runtime_version\":");

    print_identifier(
        OpenSSL_version(OPENSSL_VERSION_STRING)
    );

    printf(",\"requested_group\":");

    print_identifier(requested_group);

    printf(",\"negotiated_protocol\":");

    print_identifier(SSL_get_version(ssl));

    printf(",\"negotiated_cipher\":");

    print_identifier(cipher_name);

    printf(",\"negotiated_group_id\":%ld",
        group_id
    );

    printf(",\"negotiated_group\":");

    print_identifier(group_name);

    printf(",\"alternative_group_name\":");

    print_identifier(alternative_group);

    printf(",\"peer_signature_scheme\":");

    print_identifier(peer_signature);

    printf(",\"handshake_completed\":");

    print_boolean(
        SSL_is_init_finished(ssl)
    );

    printf(",\"session_reused\":");

    print_boolean(
        SSL_session_reused(ssl)
    );

    printf(
        ",\"certificate_verification\":"
        "\"VERIFIED\""
    );

    printf(
        ",\"hostname_verification\":"
        "\"VERIFIED\""
    );

    printf(
        ",\"trust_anchor_matches\":true"
    );

    printf(",\"peer_chain_length\":%d",
        peer_count
    );

    printf(",\"verified_chain_length\":%d",
        verified_count
    );

    printf(",\"leaf_certificate\":");

    if (!print_certificate_record(leaf)) {
        goto cleanup;
    }

    printf(",\"peer_chain\":");

    if (!print_certificate_chain(peer_chain)) {
        goto cleanup;
    }

    printf(",\"verified_chain\":");

    if (!print_certificate_chain(
        verified_chain
    )) {

        goto cleanup;
    }

    printf(
        ",\"revocation_status\":\"NOT_ASSESSED\""
    );

    printf(
        ",\"client_authentication\":\"NOT_ASSESSED\""
    );

    printf(
        ",\"overall_pqc_readiness\":\"NOT_ASSESSED\""
    );

    printf("}\n");

    if (fflush(stdout) != 0) {
        goto cleanup;
    }

    exit_code = 0;

cleanup:

    /*
     * Peer certificates and chains are
     * borrowed OpenSSL references.
     *
     * Do not free them independently.
     */

    SSL_free(ssl);

    if (socket_fd >= 0) {
        close(socket_fd);
    }

    SSL_CTX_free(ctx);

    X509_free(trust_anchor);

    alarm(0);

    if (exit_code != 0) {

        fprintf(
            stderr,
            "%s\n",
            error_code
        );
    }

    return exit_code;
}
