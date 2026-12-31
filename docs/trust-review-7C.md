# Offline trust review · Phase 11.9C.7C

Decision at ea07190 — keep public execution disabled. Trust approval remains
NOT_ASSESSED. The candidate is suitable for offline compatibility checks only.

## Evidence and limits

- The local Homebrew file contained 179 certificates. The v1 policy records
  its path and observed SHA-256. That observation alone cannot establish
  the upstream source or the intended TLS server trust purposes.
- The builder excludes one Apple Developer ID intermediate by DER fingerprint.
  The remaining 178 certificates passed the local native store and context
  checks. No independent root inventory comparison is recorded.
- Phase 7B used a temporary CA with an in-memory server. It tested the
  verification path independently of the candidate.
- The Python executor defaults to disabled with no expected CA digest.
  The native header defaults to zero and the probe exits before CA loading
  when disabled. These observations concern source defaults. No installed
  production binary was inspected.

## Recheck from the project root

Run `python scripts/trust/build_candidate.py --check` on the Mac. The command
requires the previously installed private candidate and compiles a temporary
offline verifier. It does not replace the bundle. If any check fails, preserve
the failure and review the source and policy before changing either.

The builder checks the exact v1 field sets and a SHA-256 over sorted, compact
JSON. Whitespace and object key order may vary. The digest detects changes
relative to the checked-out builder. Someone able to edit both files can change
both values. Keep code review independent of the local bundle.

## Evidence still needed before a trust decision

1. Identify an independently authenticated, versioned TLS server trust source
   and document its purpose restrictions and distrust dates.
2. Compare the complete candidate inventory by DER SHA-256 with that source.
   Record every extra or missing root and any restrictions lost in PEM export.
3. Record the reviewer, decision, date, digest, scope and next review date.
   Revisit the decision after source changes or emergency distrust events.
4. Review deployment artifact provenance and effective execution settings
   separately. A successful offline check grants no permission to connect.
