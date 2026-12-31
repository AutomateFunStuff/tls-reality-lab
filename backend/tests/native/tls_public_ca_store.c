#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "tls_public_ca_store.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

/* Build/deployment-controlled constants; deliberately unconfigured by default. */
#ifndef TLS_LAB_PUBLIC_CA_BUNDLE
#define TLS_LAB_PUBLIC_CA_BUNDLE ""
#endif
#ifndef TLS_LAB_PUBLIC_CA_SHA256
#define TLS_LAB_PUBLIC_CA_SHA256 ""
#endif

#define MAX_CERT_PEM_BYTES 65536u
static const char begin_marker[] = "-----BEGIN CERTIFICATE-----";
static const char end_marker[] = "-----END CERTIFICATE-----";
static const char hex[] = "0123456789abcdef";

const char *tls_public_ca_result_name(TlsPublicCAResult result)
{
    switch (result) {
    case TLS_CA_OK: return "PASSED";
    case TLS_CA_UNCONFIGURED: return "CA_POLICY_UNCONFIGURED";
    case TLS_CA_FILE_REJECTED: return "CA_FILE_REJECTED";
    case TLS_CA_SIZE_REJECTED: return "CA_SIZE_REJECTED";
    case TLS_CA_DIGEST_MISMATCH: return "CA_DIGEST_MISMATCH";
    case TLS_CA_INVALID_PEM: return "CA_INVALID_PEM";
    case TLS_CA_INVALID_ANCHOR: return "CA_INVALID_ANCHOR";
    case TLS_CA_DUPLICATE_ANCHOR: return "CA_DUPLICATE_ANCHOR";
    case TLS_CA_LIMIT_EXCEEDED: return "CA_LIMIT_EXCEEDED";
    default: return "CA_INTERNAL_ERROR";
    }
}

static int hex_digit(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_digest(const char *text, unsigned char out[32])
{
    if (strlen(text) != 64) return 0;
    for (size_t i = 0; i < 32; ++i) {
        int a = hex_digit((unsigned char)text[2 * i]);
        int b = hex_digit((unsigned char)text[2 * i + 1]);
        if (a < 0 || b < 0) return 0;
        out[i] = (unsigned char)((a << 4) | b);
    }
    return 1;
}

static int valid_path(const char *path)
{
    size_t n = strlen(path);
    if (n == 0 || n > 4096 || path[0] != '/') return 0;
    for (size_t i = 0; i < n; ++i)
        if ((unsigned char)path[i] < 32 || (unsigned char)path[i] == 127) return 0;
    return 1;
}

static int allowed_file(const struct stat *st)
{
    return S_ISREG(st->st_mode) &&
        (st->st_uid == 0 || st->st_uid == geteuid()) &&
        (st->st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

static TlsPublicCAResult read_bundle(
    const char *path, unsigned char **out, size_t *length
)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return TLS_CA_FILE_REJECTED;
    TlsPublicCAResult result = TLS_CA_FILE_REJECTED;
    unsigned char *data = NULL;
    size_t allocated = 0;
    struct stat info;

    if (fstat(fd, &info) != 0 || !allowed_file(&info)) goto cleanup;
    if (info.st_size <= 0 || (uintmax_t)info.st_size > TLS_PUBLIC_CA_MAX_BYTES) {
        result = TLS_CA_SIZE_REJECTED;
        goto cleanup;
    }

    size_t size = (size_t)info.st_size;
    allocated = size + 1;
    data = malloc(allocated);
    if (data == NULL) { result = TLS_CA_INTERNAL_ERROR; goto cleanup; }

    size_t total = 0;
    while (total < allocated) {
        ssize_t count = read(fd, data + total, allocated - total);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) goto cleanup;
        if (count == 0) break;
        total += (size_t)count;
    }
    if (total != size) { result = TLS_CA_SIZE_REJECTED; goto cleanup; }

    struct stat after;
    if (fstat(fd, &after) != 0 || !allowed_file(&after) ||
        after.st_size != info.st_size) goto cleanup;

    data[size] = '\0';
    *out = data;
    *length = size;
    data = NULL;
    result = TLS_CA_OK;

cleanup:
    if (data != NULL) {
        OPENSSL_cleanse(data, allocated);
        free(data);
    }
    close(fd);
    return result;
}

static int white(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int pem_body_character(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' ||
        c == '\r' || c == '\n';
}

/* Only self-signed CA roots are accepted as anchors by this conservative policy. */
static int valid_root(X509 *cert)
{
    if (X509_check_ca(cert) <= 0 || X509_check_issued(cert, cert) != X509_V_OK)
        return 0;
    EVP_PKEY *key = X509_get_pubkey(cert);
    if (key == NULL) return 0;
    int valid = X509_verify(cert, key) == 1;
    EVP_PKEY_free(key);
    return valid;
}

/* Require a single fully consumed DER certificate, not merely a valid prefix. */
static X509 *decode_certificate(const char *block, size_t size)
{
    BIO *bio = BIO_new_mem_buf(block, (int)size);
    if (bio == NULL) return NULL;
    char *name = NULL;
    char *header = NULL;
    unsigned char *der = NULL;
    long length = 0;
    X509 *cert = NULL;
    if (PEM_read_bio(bio, &name, &header, &der, &length) == 1 &&
        name != NULL && strcmp(name, "CERTIFICATE") == 0 &&
        header != NULL && header[0] == '\0' && der != NULL && length > 0) {
        const unsigned char *cursor = der;
        cert = d2i_X509(NULL, &cursor, length);
        if (cert != NULL && cursor != der + length) {
            X509_free(cert);
            cert = NULL;
        }
    }
    OPENSSL_free(name);
    OPENSSL_free(header);
    if (der != NULL) OPENSSL_free(der);
    BIO_free(bio);
    return cert;
}

static TlsPublicCAResult parse_bundle(
    const unsigned char *data, size_t size, X509_STORE *store, size_t *count
)
{
    unsigned char fingerprints[TLS_PUBLIC_CA_MAX_CERTIFICATES][32];
    const char *cursor = (const char *)data;
    const char *limit = cursor + size;
    size_t loaded = 0;
    if (memchr(data, '\0', size) != NULL) return TLS_CA_INVALID_PEM;

    while (cursor < limit) {
        while (cursor < limit && white((unsigned char)*cursor)) ++cursor;
        if (cursor == limit) break;
        if (loaded == TLS_PUBLIC_CA_MAX_CERTIFICATES) return TLS_CA_LIMIT_EXCEEDED;

        size_t remaining = (size_t)(limit - cursor);
        size_t begin_length = sizeof(begin_marker) - 1;
        if (remaining <= begin_length || memcmp(cursor, begin_marker, begin_length) != 0)
            return TLS_CA_INVALID_PEM;
        const char *body = cursor + begin_length;
        if (*body == '\r') ++body;
        if (body == limit || *body != '\n') return TLS_CA_INVALID_PEM;
        ++body;

        const char *end = strstr(body, end_marker);
        if (end == NULL || end == body || end[-1] != '\n') return TLS_CA_INVALID_PEM;
        const char *next = end + sizeof(end_marker) - 1;
        if (next < limit && *next != '\r' && *next != '\n') return TLS_CA_INVALID_PEM;
        size_t block_size = (size_t)(next - cursor);
        if (block_size > MAX_CERT_PEM_BYTES) return TLS_CA_SIZE_REJECTED;
        for (const char *p = body; p < end; ++p)
            if (!pem_body_character((unsigned char)*p)) return TLS_CA_INVALID_PEM;

        X509 *cert = decode_certificate(cursor, block_size);
        if (cert == NULL) return TLS_CA_INVALID_PEM;

        TlsPublicCAResult result = TLS_CA_OK;
        unsigned int digest_length = 0;
        unsigned char fingerprint[EVP_MAX_MD_SIZE];
        if (!valid_root(cert)) result = TLS_CA_INVALID_ANCHOR;
        else if (X509_digest(cert, EVP_sha256(), fingerprint, &digest_length) != 1 ||
                 digest_length != 32) result = TLS_CA_INTERNAL_ERROR;

        if (result == TLS_CA_OK) {
            for (size_t i = 0; i < loaded; ++i)
                if (CRYPTO_memcmp(fingerprints[i], fingerprint, 32) == 0)
                    result = TLS_CA_DUPLICATE_ANCHOR;
        }
        if (result == TLS_CA_OK && X509_STORE_add_cert(store, cert) != 1)
            result = TLS_CA_INTERNAL_ERROR;
        X509_free(cert);
        if (result != TLS_CA_OK) return result;

        memcpy(fingerprints[loaded], fingerprint, 32);
        ++loaded;
        cursor = next;
    }

    if (loaded == 0) return TLS_CA_INVALID_PEM;
    *count = loaded;
    return TLS_CA_OK;
}

TlsPublicCAResult tls_public_ca_store_load(
    X509_STORE **store, TlsPublicCAEvidence *evidence
)
{
    if (store != NULL) *store = NULL;
    if (evidence != NULL) memset(evidence, 0, sizeof(*evidence));
    if (store == NULL || evidence == NULL) return TLS_CA_INTERNAL_ERROR;

    unsigned char expected[32];
    if (!valid_path(TLS_LAB_PUBLIC_CA_BUNDLE) ||
        !decode_digest(TLS_LAB_PUBLIC_CA_SHA256, expected))
        return TLS_CA_UNCONFIGURED;

    if (OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1)
        return TLS_CA_INTERNAL_ERROR;

    unsigned char *data = NULL;
    size_t size = 0;
    TlsPublicCAResult result = read_bundle(TLS_LAB_PUBLIC_CA_BUNDLE, &data, &size);
    if (result != TLS_CA_OK) return result;

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    X509_STORE *candidate = NULL;
    size_t count = 0;
    if (EVP_Digest(data, size, digest, &n, EVP_sha256(), NULL) != 1 || n != 32) {
        result = TLS_CA_INTERNAL_ERROR;
        goto cleanup;
    }
    if (CRYPTO_memcmp(digest, expected, 32) != 0) {
        result = TLS_CA_DIGEST_MISMATCH;
        goto cleanup;
    }

    candidate = X509_STORE_new();
    if (candidate == NULL) { result = TLS_CA_INTERNAL_ERROR; goto cleanup; }
    result = parse_bundle(data, size, candidate, &count);
    if (result != TLS_CA_OK) goto cleanup;

    evidence->certificate_count = count;
    evidence->bundle_bytes = size;
    for (size_t i = 0; i < 32; ++i) {
        evidence->bundle_sha256[2 * i] = hex[digest[i] >> 4];
        evidence->bundle_sha256[2 * i + 1] = hex[digest[i] & 15];
    }
    *store = candidate;
    candidate = NULL;

cleanup:
    X509_STORE_free(candidate);
    OPENSSL_cleanse(data, size + 1);
    free(data);
    return result;
}
