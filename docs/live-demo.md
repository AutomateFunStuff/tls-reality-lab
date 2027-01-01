# Two TLS 1.3 connections to example.com

[Run the lab](../README.md#run-the-published-image) · [Watch the short demo](images/tls-demo.gif)

These screenshots show two connections made from one local lab. The negotiated algorithms, certificate path and remaining certificate lifetime describe those runs. Your results may differ.

## 1. Read the hybrid result

In **Overview**, look at the post-quantum status. The client and server used hybrid key exchange. The server authenticated itself with a classical signature. Both can be true in the same handshake.

![Overview with hybrid exchange and verified server identity](images/overview.png)

## 2. Follow the handshake

Select **ServerHello** in the illustrated sequence. The server selected a cipher suite and returned its key share. The lab illustrates a typical exchange using the negotiated values. It did not capture packets or message timing.

![ServerHello selected in the six-step TLS 1.3 walkthrough](images/handshake.png)

## 3. Separate key exchange from authentication

X25519 and ML-KEM-768 both contributed to the shared secret. The server used ECDSA P-256 with SHA-256 to sign the handshake. AES-256-GCM protected records.

![Negotiation panel showing the shared secret, record protection, hash and peer signature scheme](images/negotiation.png)

## 4. Check what OpenSSL verified

The hostname and certificate path passed verification. The lab leaves revocation, HTTP content, application vulnerabilities and other protocol versions unassessed.

![Security view showing verified identity, leaf validity and limits](images/security.png)

## 5. Trace the certificate path

The verified path starts at the example.com leaf and ends at SSL.com TLS ECC Root CA 2022. Both lists contained four certificates in this run. Matching counts alone do not prove that two chains are identical.

![Certificate explorer with the leaf selected and four certificates in the verified path](images/certificates.png)

## 6. Compare the two runs

The second connection requested classical X25519. Read across the highlighted row and compare it with the unchanged peer signature, cipher suite and leaf SHA-256 fingerprint.

![Comparison with X25519 and X25519MLKEM768 in the highlighted row](images/comparison.png)

## 7. Interpret the classical result

The PQC view below describes only the classical connection. That connection alone cannot tell us whether the server accepts a hybrid group. The earlier hybrid connection supplied that evidence. Neither result establishes overall post-quantum readiness.

![Classical X25519, ECDSA authentication and overall readiness unassessed](images/pqc.png)
