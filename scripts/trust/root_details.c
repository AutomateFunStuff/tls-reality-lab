/* Inspect one DER certificate from stdin without loading any trust store. */
#include <openssl/x509v3.h>
#include <openssl/bn.h>
#include <stdio.h>
#include <time.h>

static int date_line(const ASN1_TIME *value)
{
    struct tm t;
    if (ASN1_TIME_to_tm(value, &t) != 1) return 0;
    return printf("%04d-%02d-%02dT%02d:%02d:%02dZ\n", t.tm_year + 1900,
                  t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec) > 0;
}

int main(void)
{
    X509 *x = d2i_X509_fp(stdin, NULL);
    if (!x) return 1;
    EVP_PKEY *key = X509_get0_pubkey(x);
    BIGNUM *bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(x), NULL);
    char *serial = bn ? BN_bn2hex(bn) : NULL;
    int rc = 1;
    X509_NAME *s = X509_get_subject_name(x), *i = X509_get_issuer_name(x);
    int self = X509_NAME_cmp(s, i);
    const char *sig = OBJ_nid2sn(X509_get_signature_nid(x));
    uint32_t flags = X509_get_extension_flags(x);
    if (!key || !serial || !sig || self == -2 || (flags & EXFLAG_INVALID)) goto done;
    if (X509_NAME_print_ex_fp(stdout, s, 0, XN_FLAG_RFC2253) < 0) goto done;
    putchar('\n');
    if (X509_NAME_print_ex_fp(stdout, i, 0, XN_FLAG_RFC2253) < 0) goto done;
    putchar('\n');
    puts(serial);
    if (!date_line(X509_get0_notBefore(x)) || !date_line(X509_get0_notAfter(x))) goto done;
    const char *type = EVP_PKEY_get0_type_name(key);
    if (!type) goto done;
    printf("%s\n%d\n%s\n", type, EVP_PKEY_get_bits(key), sig);
    int crit = -1;
    BASIC_CONSTRAINTS *bc = X509_get_ext_d2i(x, NID_basic_constraints, &crit, NULL);
    if (!bc && crit != -1) goto done;
    puts(!bc ? "ABSENT" : bc->ca ? "CA_TRUE" : "CA_FALSE");
    if (bc && bc->pathlen) {
        int64_t n;
        if (!ASN1_INTEGER_get_int64(&n, bc->pathlen) || n < 0) {
            BASIC_CONSTRAINTS_free(bc);
            goto done;
        }
        printf("%lld\n", (long long)n);
    } else puts("NONE");
    BASIC_CONSTRAINTS_free(bc);
    if (flags & EXFLAG_KUSAGE) printf("%u\n", (unsigned)X509_get_key_usage(x));
    else puts("ABSENT");
    puts(self == 0 ? "YES" : "NO");
    if (self != 0) puts("NOT_APPLICABLE");
    else {
        int ok = X509_verify(x, key);
        puts(ok == 1 ? "VERIFIED" : "NOT_VERIFIED");
    }
    rc = ferror(stdout) ? 1 : 0;
done:
    OPENSSL_free(serial);
    BN_free(bn);
    X509_free(x);
    return rc;
}
