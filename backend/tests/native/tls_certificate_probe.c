#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <time.h>

#include <sys/stat.h>
#include <arpa/inet.h>

#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <openssl/objects.h>


#define MAX_INPUT_BYTES 262144
#define MAX_IDENTITY_BYTES 2048
#define MAX_COMMON_NAME_BYTES 253
#define MAX_SAN_ENTRIES 100
#define MAX_SERIAL_LENGTH 128
#define PROBE_TIMEOUT 10


/* ==========================================
 * 1. Safe JSON Output
 * ========================================== */

static void print_json_string(
    const unsigned char *value,
    size_t length
)
{
    if (value == NULL) {
        printf("null");
        return;
    }

    putchar('"');

    for (size_t i = 0; i < length; i++) {

        unsigned char c = value[i];

        if (c == '"' || c == '\\') {

            putchar('\\');
            putchar(c);

        } else if (c < 32 || c == 127) {

            printf("\\u%04x", (unsigned int)c);

        } else {

            putchar(c);
        }
    }

    putchar('"');
}


static void print_string(const char *value)
{
    print_json_string(
        (const unsigned char *)value,
        value == NULL ? 0 : strlen(value)
    );
}


static void print_positive_integer(
    int value,
    int maximum
)
{
    if (value > 0 && value <= maximum) {

        printf("%d", value);

    } else {

        printf("null");
    }
}


/* ==========================================
 * 2. Bounded Public Certificate Input
 * ========================================== */

static X509 *load_certificate(
    const char *path
)
{
    int fd = -1;

    X509 *certificate = NULL;

    BIO *bio = NULL;

    unsigned char *buffer = NULL;

    struct stat information;

    if (path == NULL || path[0] != '/') {

        return NULL;
    }

    fd = open(
        path,
        O_RDONLY | O_NOFOLLOW |
        O_NONBLOCK | O_CLOEXEC
    );

    if (fd < 0) {

        goto cleanup;
    }

    if (
        fstat(fd, &information) != 0 ||
        !S_ISREG(information.st_mode) ||
        information.st_size <= 0 ||
        information.st_size > MAX_INPUT_BYTES
    ) {

        goto cleanup;
    }

    buffer = malloc(MAX_INPUT_BYTES + 1);

    if (buffer == NULL) {

        goto cleanup;
    }

    size_t total = 0;

    while (total <= MAX_INPUT_BYTES) {

        ssize_t count = read(
            fd,
            buffer + total,
            MAX_INPUT_BYTES + 1 - total
        );

        if (count < 0) {

            goto cleanup;
        }

        if (count == 0) {

            break;
        }

        total += (size_t)count;
    }

    if (
        total == 0 ||
        total > MAX_INPUT_BYTES
    ) {

        goto cleanup;
    }

    /*
     * Require a public certificate PEM header.
     * Do not accept private-key PEM input.
     */

    static const char header[] =
        "-----BEGIN CERTIFICATE-----";

    if (
        total < sizeof(header) - 1 ||
        memcmp(
            buffer,
            header,
            sizeof(header) - 1
        ) != 0
    ) {

        goto cleanup;
    }

    /*
     * Reject additional PEM objects and
     * unexpected trailing content.
     */

    static const char footer[] =
        "-----END CERTIFICATE-----";

    buffer[total] = '\0';

    if (memchr(buffer, '\0', total) != NULL) {

        goto cleanup;
    }

    const char *end = strstr(
        (const char *)buffer,
        footer
    );

    if (end == NULL) {

        goto cleanup;
    }

    const char *next = end + sizeof(footer) - 1;

    const char *limit =
        (const char *)buffer + total;

    while (next < limit) {

        if (
            *next != '\n' &&
            *next != '\r' &&
            *next != ' ' &&
            *next != '\t'
        ) {

            goto cleanup;
        }

        next++;
    }

    bio = BIO_new_mem_buf(
        buffer,
        (int)total
    );

    if (bio == NULL) {

        goto cleanup;
    }

    certificate = PEM_read_bio_X509(
        bio,
        NULL,
        NULL,
        NULL
    );

cleanup:

    BIO_free(bio);

    if (buffer != NULL) {

        OPENSSL_cleanse(
            buffer,
            MAX_INPUT_BYTES + 1
        );

        free(buffer);
    }

    if (fd >= 0) {

        close(fd);
    }

    return certificate;
}


/* ==========================================
 * 3. Certificate Identity
 * ========================================== */

static int print_x509_name(
    const X509_NAME *name
)
{
    if (name == NULL) {

        printf("null");
        return 1;
    }

    BIO *bio = BIO_new(BIO_s_mem());

    if (bio == NULL) {

        return 0;
    }

    int result = 0;

    if (
        X509_NAME_print_ex(
            bio,
            name,
            0,
            XN_FLAG_RFC2253
        ) < 0
    ) {

        goto cleanup;
    }

    char *data = NULL;

    long length = BIO_get_mem_data(
        bio,
        &data
    );

    if (
        length < 0 ||
        length > MAX_IDENTITY_BYTES
    ) {

        goto cleanup;
    }

    if (length == 0) {

        printf("null");

    } else {

        print_json_string(
            (const unsigned char *)data,
            (size_t)length
        );
    }

    result = 1;

cleanup:

    BIO_free(bio);

    return result;
}


static int print_common_name(
    const X509_NAME *name
)
{
    if (name == NULL) {

        printf("null");
        return 1;
    }

    int index = X509_NAME_get_index_by_NID(
        name,
        NID_commonName,
        -1
    );

    if (index < 0) {

        printf("null");
        return 1;
    }

    /*
     * Do not silently select between
     * multiple common names.
     */

    if (
        X509_NAME_get_index_by_NID(
            name,
            NID_commonName,
            index
        ) >= 0
    ) {

        return 0;
    }

    X509_NAME_ENTRY *entry =
        X509_NAME_get_entry(name, index);

    if (entry == NULL) {

        return 0;
    }

    ASN1_STRING *value =
        X509_NAME_ENTRY_get_data(entry);

    if (value == NULL) {

        return 0;
    }

    unsigned char *utf8 = NULL;

    int length = ASN1_STRING_to_UTF8(
        &utf8,
        value
    );

    if (
        length <= 0 ||
        length > MAX_COMMON_NAME_BYTES
    ) {

        OPENSSL_free(utf8);
        return 0;
    }

    print_json_string(
        utf8,
        (size_t)length
    );

    OPENSSL_free(utf8);

    return 1;
}


/* ==========================================
 * 4. Serial Number and Fingerprint
 * ========================================== */

static int print_serial_number(
    X509 *certificate
)
{
    const ASN1_INTEGER *serial =
        X509_get0_serialNumber(certificate);

    if (serial == NULL) {

        return 0;
    }

    BIGNUM *number = ASN1_INTEGER_to_BN(
        serial,
        NULL
    );

    if (number == NULL) {

        return 0;
    }

    if (
        BN_is_negative(number) ||
        BN_is_zero(number)
    ) {

        BN_free(number);
        return 0;
    }

    char *hex = BN_bn2hex(number);

    BN_free(number);

    if (hex == NULL) {

        return 0;
    }

    size_t length = strlen(hex);

    if (
        length == 0 ||
        length > MAX_SERIAL_LENGTH
    ) {

        OPENSSL_free(hex);
        return 0;
    }

    print_string(hex);

    OPENSSL_free(hex);

    return 1;
}


static int print_fingerprint(
    X509 *certificate
)
{
    unsigned char digest[EVP_MAX_MD_SIZE];

    unsigned int length = 0;

    if (
        X509_digest(
            certificate,
            EVP_sha256(),
            digest,
            &length
        ) != 1 ||
        length != 32
    ) {

        return 0;
    }

    putchar('"');

    for (unsigned int i = 0; i < length; i++) {

        printf("%02X", (unsigned int)digest[i]);
    }

    putchar('"');

    return 1;
}


/* ==========================================
 * 5. UTC Validity Timestamps
 * ========================================== */

static int print_asn1_time(
    const ASN1_TIME *value
)
{
    struct tm converted;

    memset(
        &converted,
        0,
        sizeof(converted)
    );

    if (
        value == NULL ||
        ASN1_TIME_to_tm(
            value,
            &converted
        ) != 1
    ) {

        return 0;
    }

    int year = converted.tm_year + 1900;

    if (year < 1 || year > 9999) {

        return 0;
    }

    char timestamp[32];

    int length = snprintf(
        timestamp,
        sizeof(timestamp),
        "%04d-%02d-%02dT%02d:%02d:%02dZ",
        year,
        converted.tm_mon + 1,
        converted.tm_mday,
        converted.tm_hour,
        converted.tm_min,
        converted.tm_sec
    );

    if (length != 20) {

        return 0;
    }

    print_string(timestamp);

    return 1;
}


/* ==========================================
 * 6. Algorithm Object Identifiers
 * ========================================== */

static int print_algorithm_oid(
    const ASN1_OBJECT *object
)
{
    char identifier[129];

    if (object == NULL) {

        return 0;
    }

    int length = OBJ_obj2txt(
        identifier,
        sizeof(identifier),
        object,
        1
    );

    if (
        length <= 0 ||
        length >= (int)sizeof(identifier)
    ) {

        return 0;
    }

    print_string(identifier);

    return 1;
}


static int print_public_key_algorithm(
    X509 *certificate
)
{
    X509_PUBKEY *public_key =
        X509_get_X509_PUBKEY(certificate);

    ASN1_OBJECT *algorithm = NULL;

    if (
        public_key == NULL ||
        X509_PUBKEY_get0_param(
            &algorithm,
            NULL,
            NULL,
            NULL,
            public_key
        ) != 1
    ) {

        return 0;
    }

    return print_algorithm_oid(algorithm);
}


static int print_signature_algorithm(
    X509 *certificate
)
{
    const X509_ALGOR *algorithm = NULL;

    const ASN1_OBJECT *object = NULL;

    X509_get0_signature(
        NULL,
        &algorithm,
        certificate
    );

    if (algorithm == NULL) {

        return 0;
    }

    X509_ALGOR_get0(
        &object,
        NULL,
        NULL,
        algorithm
    );

    return print_algorithm_oid(object);
}


/* ==========================================
 * 7. Subject Alternative Names
 * ========================================== */

static int print_san_entries(
    const GENERAL_NAMES *names,
    int requested_type
)
{
    putchar('[');

    int printed = 0;

    int count = names == NULL
        ? 0
        : sk_GENERAL_NAME_num(names);

    for (int i = 0; i < count; i++) {

        const GENERAL_NAME *name =
            sk_GENERAL_NAME_value(names, i);

        if (name == NULL) {

            return 0;
        }

        int type = -1;

        const void *value =
            GENERAL_NAME_get0_value(
                name,
                &type
            );

        if (type != requested_type) {

            continue;
        }

        if (value == NULL) {

            return 0;
        }

        const ASN1_STRING *string = value;

        int length = ASN1_STRING_length(string);

        const unsigned char *data =
            ASN1_STRING_get0_data(string);

        if (data == NULL || length <= 0) {

            return 0;
        }

        if (printed > 0) {

            putchar(',');
        }

        if (type == GEN_DNS) {

            if (length > MAX_COMMON_NAME_BYTES) {

                return 0;
            }

            for (int j = 0; j < length; j++) {

                if (data[j] < 33 || data[j] > 126) {

                    return 0;
                }
            }

            print_json_string(
                data,
                (size_t)length
            );

        } else if (type == GEN_IPADD) {

            char address[INET6_ADDRSTRLEN];

            int family;

            if (length == 4) {

                family = AF_INET;

            } else if (length == 16) {

                family = AF_INET6;

            } else {

                return 0;
            }

            if (
                inet_ntop(
                    family,
                    data,
                    address,
                    sizeof(address)
                ) == NULL
            ) {

                return 0;
            }

            print_string(address);
        }

        printed++;
    }

    putchar(']');

    return 1;
}


/* ==========================================
 * 8. Certificate Metadata Extraction
 * ========================================== */

static int extract_metadata(
    X509 *certificate
)
{
    int result = 0;

    int extension_status = -1;

    GENERAL_NAMES *names = X509_get_ext_d2i(
        certificate,
        NID_subject_alt_name,
        &extension_status,
        NULL
    );

    if (
        names == NULL &&
        extension_status != -1
    ) {

        goto cleanup;
    }

    if (
        names != NULL &&
        sk_GENERAL_NAME_num(names)
            > MAX_SAN_ENTRIES
    ) {

        goto cleanup;
    }

    EVP_PKEY *key =
        X509_get0_pubkey(certificate);

    long version =
        X509_get_version(certificate);

    if (version < 0 || version > 2) {

        goto cleanup;
    }

    printf("{\"version\":%ld", version + 1);

    printf(",\"subject\":");

    if (
        !print_x509_name(
            X509_get_subject_name(certificate)
        )
    ) {

        goto cleanup;
    }

    printf(",\"issuer\":");

    if (
        !print_x509_name(
            X509_get_issuer_name(certificate)
        )
    ) {

        goto cleanup;
    }

    printf(",\"common_name\":");

    if (
        !print_common_name(
            X509_get_subject_name(certificate)
        )
    ) {

        goto cleanup;
    }

    printf(",\"serial_number\":");

    if (!print_serial_number(certificate)) {

        goto cleanup;
    }

    printf(",\"sha256_fingerprint\":");

    if (!print_fingerprint(certificate)) {

        goto cleanup;
    }

    printf(",\"not_before\":");

    if (
        !print_asn1_time(
            X509_get0_notBefore(certificate)
        )
    ) {

        goto cleanup;
    }

    printf(",\"not_after\":");

    if (
        !print_asn1_time(
            X509_get0_notAfter(certificate)
        )
    ) {

        goto cleanup;
    }

    printf(",\"public_key_algorithm\":");

    if (
        !print_public_key_algorithm(
            certificate
        )
    ) {

        goto cleanup;
    }

    printf(",\"public_key_bits\":");

    print_positive_integer(
        key == NULL ? 0 : EVP_PKEY_get_bits(key),
        1048576
    );

    printf(",\"public_key_security_bits\":");

    print_positive_integer(
        key == NULL
            ? 0
            : EVP_PKEY_get_security_bits(key),
        1024
    );

    printf(",\"public_key_curve\":");

    char curve[129];

    size_t curve_length = 0;

    if (
        key != NULL &&
        EVP_PKEY_is_a(key, "EC") == 1 &&
        EVP_PKEY_get_group_name(
            key,
            curve,
            sizeof(curve),
            &curve_length
        ) == 1 &&
        curve_length > 0 &&
        curve_length < sizeof(curve)
    ) {

        print_string(curve);

    } else {

        printf("null");
    }

    printf(",\"signature_algorithm\":");

    if (
        !print_signature_algorithm(
            certificate
        )
    ) {

        goto cleanup;
    }

    printf(",\"dns_sans\":");

    if (!print_san_entries(names, GEN_DNS)) {

        goto cleanup;
    }

    printf(",\"ip_sans\":");

    if (!print_san_entries(names, GEN_IPADD)) {

        goto cleanup;
    }

    printf("}\n");

    if (fflush(stdout) != 0) {

        goto cleanup;
    }

    result = 1;

cleanup:

    GENERAL_NAMES_free(names);

    return result;
}


/* ==========================================
 * 9. Restricted Program Entry Point
 * ========================================== */

int main(int argc, char **argv)
{
    if (argc != 2) {

        fprintf(
            stderr,
            "INVALID_ARGUMENT_COUNT\n"
        );

        return 2;
    }

    if (argv[1][0] != '/') {

        fprintf(
            stderr,
            "INVALID_CERTIFICATE_PATH\n"
        );

        return 2;
    }

    alarm(PROBE_TIMEOUT);

    if (
        OPENSSL_init_crypto(
            OPENSSL_INIT_NO_LOAD_CONFIG,
            NULL
        ) != 1
    ) {

        fprintf(
            stderr,
            "INITIALIZATION_FAILED\n"
        );

        return 1;
    }

    X509 *certificate =
        load_certificate(argv[1]);

    if (certificate == NULL) {

        fprintf(
            stderr,
            "CERTIFICATE_INPUT_REJECTED\n"
        );

        return 1;
    }

    int success =
        extract_metadata(certificate);

    X509_free(certificate);

    alarm(0);

    if (!success) {

        fprintf(
            stderr,
            "METADATA_EXTRACTION_FAILED\n"
        );

        return 1;
    }

    return 0;
}
