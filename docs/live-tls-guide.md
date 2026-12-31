# Using Live TLS on your Mac

## Start and stop the lab

From the project root on a Mac with the existing backend virtual environment, trust setup and frontend dependencies installed, run `python3 scripts/lab.py` for preview only. To enable live handshakes, use `python3 scripts/lab.py --live` instead. Stop any earlier lab terminals first.

Wait for **Lab ready** and open http://127.0.0.1:5173/. Ctrl+C in the launcher terminal stops both services. The launcher leaves existing port owners alone. If a port is busy, inspect the listener using the command printed by the launcher.

**API online** means that the local demo preview responded correctly. The dashboard checks it when opened, on returning to the tab and every 30 seconds while visible. These checks do not resolve or contact the demo website. A live connection still requires live mode, a permitted hostname and successful verification.

## Follow a connection

Live TLS opens first. Learning Lab contains separate simulations. You can switch between workspaces and return to the same live result. Keep the demo URL for your first run. Select **Preview** to check local authorization without contacting the destination. Select **Classical** and **Run handshake** to make one TLS connection. No web page is fetched.

Read the explanation below the result. It connects the selected hostname, key exchange, encryption, server signature and certificate path to this connection. The walkthrough illustrates protocol steps. It is not a packet capture.

Choose **Compare with hybrid** and run the other mode to compare two connections. A site can change certificates or route requests to different servers between attempts. An unsuccessful hybrid attempt does not prove the service lacks hybrid support everywhere.

## Explore your result

- **Overview** explains the connection and its limits. **Handshake** illustrates the message flow using observed parameters.
- **Negotiation** explains the selected algorithms. **Security** covers identity, expiry and unassessed checks. **Certificates** shows the verified and server-sent paths.
- **PQC** separates key establishment from authentication. **Comparison** requires a second explicit handshake at the same hostname. After comparison, the other sections describe the latest run.
- **Failure intelligence** appears after an unsuccessful request. If the second run fails, the first stays available only for retrying the comparison.

Changing the URL or mode, starting a preview, clearing results or reloading discards the previous report. Use the comparison control to retain the first result when switching modes. Results are held in page memory only.

## Approve additional HTTPS origins

The demo always uses ISRG Root X1. No additional site is enabled until the local operator explicitly approves it. Only approve sites you have permission to test.

1. From the project root, run `backend/.venv/bin/python scripts/trust/check_anchors.py`. This checks the existing managed candidate offline, prints DER SHA-256 fingerprints and checks each root in isolation. A failed check does not authorize a fallback. If the managed candidate has changed, review it before proceeding. Do not replace the expected digest just to pass.
2. Confirm the approved root for each site with the service owner or your certificate inventory. Compare its fingerprint with your trusted records. A matching name alone is insufficient. A passing local check only indicates technical availability.
3. Edit `~/.tls-reality-lab/authorized-origin.txt` under the account running the lab. Keep the directory at mode 700 and file at 600. Use a regular file, no symlinks. To initialize a missing file without overwriting existing entries, run the following.

```sh
(umask 077 && mkdir -p "$HOME/.tls-reality-lab" && set -C && : > "$HOME/.tls-reality-lab/authorized-origin.txt")
```

Use one exact lowercase HTTPS origin, one space and one case-sensitive root name per line. Examples below are placeholders. Replace both the hosts and roots with your approved values.

```text
https://service.example.org DigiCert Global Root G2
https://portal.example.org ISRG Root X1
```

Supported names are ISRG Root X1, ISRG Root X2, DigiCert Global Root G2, DigiCert Global Root G3, GTS Root R1, GTS Root R4 and Amazon Root CA 1. The list uses fixed DER and canonical PEM pins from the corresponding system CA files on the build host. The lab selects the matching certificate from the local managed candidate. It never imports the whole bundle into the connection.

The original single URL without a root still selects X1. For multiple sites each line must include its root. Use plain ASCII, LF endings, up to 16 unique entries and no blank lines, trailing slash, path, explicit port, credentials, wildcard or demo override. A malformed list disables all additional sites. Remove the file to return to demo only.

4. Enter one approved origin in Live TLS and select **Preview**. Confirm the configured root in the header. Preview only checks policy. Select **Classical** and **Run handshake** for one TLS 1.3 connection. Confirm the verified path ends at the expected root. Hybrid mode requires separate server support.

## Troubleshooting

- **Outside your local allowlist** means the API declined the origin before DNS. Check the file, permissions and exact hostname. A parent domain does not authorize subdomains.
- **API unavailable** means you should check that the local service is running on port 8011. If the port is busy, identify the existing process before starting another copy.
- **Live mode disabled** means the API needs to be restarted with `python3 scripts/lab.py --live`. Keep both services on loopback.

## FAQ

**Why does a site work in my browser and fail here?** The lab restricts the trust anchor and requested key exchange. A browser may accept other paths or groups. Keep verification enabled.

**Does Verified mean the website is safe?** It means the certificate path and hostname checks passed for this connection. The lab does not assess revocation or website content.

**Is the whole connection post-quantum?** A hybrid group describes key establishment. Read the peer signature separately to see how the server authenticated.

**What remains on disk?** The lab keeps results in page memory. Your authorization file and trust configuration persist. Live connections can be visible to DNS providers and the destination.
