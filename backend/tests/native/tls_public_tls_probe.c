/* Restricted process entrypoint for the public-native TLS metadata client.
 * Public execution is disabled unless explicitly enabled at build time.
 * No runtime CA path, port, enable flag, DNS resolution or application data.
 */
#define _POSIX_C_SOURCE 200809L
#include "tls_public_tls_client.h"
#include "tls_public_destination_policy.h"
#include "tls_public_ca_store.h"
#include "tls_public_certificate_evidence.h"

#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char *handshake_error(TlsPublicResult result)
{
    switch (result) {
    case TLS_PUBLIC_EXECUTION_DISABLED: return "PUBLIC_EXECUTION_DISABLED";
    case TLS_PUBLIC_DESTINATION_REJECTED: return "DESTINATION_POLICY_REJECTED";
    case TLS_PUBLIC_GROUP_REJECTED: return "GROUP_NOT_APPROVED";
    case TLS_PUBLIC_DEADLINE_EXCEEDED: return "DEADLINE_EXCEEDED";
    case TLS_PUBLIC_VERIFICATION_FAILED: return "CERTIFICATE_VERIFICATION_FAILED";
    case TLS_PUBLIC_CONNECTION_FAILED: return "CONNECTION_FAILED";
    case TLS_PUBLIC_HANDSHAKE_FAILED: return "HANDSHAKE_NOT_CONFIRMED";
    case TLS_PUBLIC_EVIDENCE_FAILED: return "EVIDENCE_REJECTED";
    default: return "TLS_CONFIGURATION_FAILED";
    }
}

int main(int argc, char **argv)
{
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
    if (!TLS_LAB_ENABLE_PUBLIC_NATIVE) {
        fputs("PUBLIC_EXECUTION_DISABLED\n", stderr);
        return 2;
    }

    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 1;
    /* Hard process deadline includes CA loading and handshake. */
    alarm(10);
    X509_STORE *store = NULL;
    TlsPublicCAEvidence ca;
    if (tls_public_ca_store_load(&store, &ca) != TLS_CA_OK) {
        alarm(0);
        fputs("CA_TRUST_FAILED\n", stderr);
        return 2;
    }

    TlsPublicHandshakeEvidence evidence;
    TlsPublicResult result = tls_public_tls_connect_observed(
        argv[1], argv[2], argv[3], store, &evidence, tls_public_write_session_prefix);
    X509_STORE_free(store);
    if (result != TLS_PUBLIC_OK) {
        alarm(0);
        fprintf(stderr, "%s\n", handshake_error(result));
        return 2;
    }

    if (printf(",\"source\":\"NATIVE_PUBLIC_TLS_PROBE\","
        "\"network_scope\":\"PUBLIC_TLS_ONLY\","
        "\"hostname\":\"%s\",\"ip_address\":\"%s\",\"port\":443,"
        "\"requested_group\":\"%s\"", destination.hostname, argv[1], argv[3]) < 0) return 1;
    if (printf(",\"handshake_completed\":true,\"session_reused\":false,"
        "\"certificate_verification\":\"VERIFIED\",\"hostname_verification\":\"VERIFIED\","
        "\"ca_bundle_sha256\":\"%s\",\"ca_certificate_count\":%zu,"
        "\"revocation_status\":\"NOT_ASSESSED\",\"client_authentication\":\"NOT_ASSESSED\","
        "\"overall_pqc_readiness\":\"NOT_ASSESSED\"}\n",
        ca.bundle_sha256, ca.certificate_count) < 0 || fflush(stdout) != 0) return 1;
    alarm(0);
    return 0;
}
