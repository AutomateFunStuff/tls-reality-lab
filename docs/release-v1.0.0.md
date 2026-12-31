# TLS Reality Lab v1.0.0 · local release notes

This release targets a single Apple Silicon Mac. It brings together Live TLS, Learning Lab, an interactive explanation of a TLS 1.3 handshake, certificate path inspection, key exchange comparison, failure guidance and the in-app FAQ. Hosted deployment is outside this release.

## Evidence before release packaging

At commit `531fc08`, the Mac regression run reported 1,402 frontend and 1,816 backend tests passing, clean lint and a successful production build. All seven selectable roots passed offline checks. Live browser runs demonstrated the X1 and X2 test sites, including hybrid key exchange with classical authentication. Other roots have offline coverage only. Current release checks supersede these historical counts.

## Validate the release tree

Stop existing lab processes. From a clean checkout or after staging the intended changes, run `python3 scripts/release_check.py`. The script exports the Git index into a temporary directory. It installs dependencies, builds and tests, constructs a fresh trust candidate in a temporary home, checks the seven anchors, compiles four native integration helpers, runs pytest and checks local preview behavior. It reports a Git tree ID. Package managers may contact registries and use their usual caches. The launcher smoke test never submits a live request.

If a check fails, resolve it before tagging. For a changed Homebrew bundle, inspect the inventory and trust policy. If a tracked dependency or fixture is missing, add only the reviewed source material, stage it and rerun. No test requires a private key from your personal account.

## Browser acceptance on the release candidate

- Launch on loopback and confirm the default X1 demo preview. An unapproved origin must fail before DNS.
- Enable live mode explicitly. Verify the demo hostname and anchor. Use the comparison control, then run the other mode. Confirm separate results for the same origin.
- For an already approved X2 test site, confirm the verified path ends at ISRG Root X2. Check the peer list separately.
- Navigate to Learning Lab and back. Verify the same live result remains. Clear it and reload to confirm the evidence disappears.
- Stop the launcher and confirm both ports are reusable.

## Release and recovery

Verify the committed tree equals the checked tree with `git rev-parse 'HEAD^{tree}'`. Review the branch history and working status. Use a fast-forward merge only if main is an ancestor of the candidate. Create the annotated v1.0.0 tag on the verified commit. No push or public deployment is required.

For recovery, stop the launcher and use a separate checkout of the prior approved commit with its own dependencies. Review compatibility with existing trust configuration before re-enabling live mode. Preserve release tags and history.
