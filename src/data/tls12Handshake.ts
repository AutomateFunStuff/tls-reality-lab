
import type {
  HandshakeScenario,
} from "../types/handshake";


export const tls12Handshake: HandshakeScenario = {

  id: "tls12-full-handshake",

  title: "TLS 1.2 Full Handshake",

  version: "TLS 1.2",

  source: "SIMULATED",

  description:
    "A simulated TLS 1.2 full handshake using ECDHE key exchange, RSA server authentication and AES-128-GCM authenticated encryption.",

  messages: [

    // ======================================
    // 1. ClientHello
    // ======================================

    {
      id: 1,

      name: "ClientHello",

      sender: "CLIENT",

      receiver: "SERVER",

      protection: "PLAINTEXT",

      summary:
        "The client advertises its supported TLS capabilities.",

      explanation:
        "The client advertises its maximum TLS version, supported cipher suites, elliptic curve groups, signature algorithms, server name and application protocols.",

      fields: [

        {
          name: "Client Version",
          value: "0x0303",
          explanation:
            "The TLS 1.2 ClientHello version identifier.",
        },

        {
          name: "Supported Versions",
          value: "TLS 1.2",
          explanation:
            "The protocol capability represented by this simulation. A traditional TLS 1.2 ClientHello does not require the supported_versions extension.",
        },

        {
          name: "Cipher Suites",
          value:
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
          explanation:
            "The cipher suites offered by the client, including key exchange, authentication and encryption capabilities.",
        },

        {
          name: "Supported Groups",
          value: "X25519, secp256r1, secp384r1",
          explanation:
            "The elliptic curve groups supported by the client.",
        },

        {
          name: "Signature Algorithms",
          value:
            "rsa_pkcs1_sha256, rsa_pkcs1_sha384, ecdsa_secp256r1_sha256",
          explanation:
            "Normalized names for the signature algorithm capabilities represented in this simulation.",
        },

        {
          name: "SNI",
          value: "www.example.com",
          explanation:
            "The requested server hostname.",
        },

        {
          name: "ALPN",
          value: "h2, http/1.1",
          explanation:
            "The application protocols offered by the client.",
        },

        {
          name: "Compression Methods",
          value: "null",
          explanation:
            "TLS-level compression is disabled.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.1.2",
    },


    // ======================================
    // 2. ServerHello
    // ======================================

    {
      id: 2,

      name: "ServerHello",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "PLAINTEXT",

      summary:
        "The server selects the TLS version and cipher suite.",

      explanation:
        "The server selects a mutually supported cipher suite and returns the selected application protocol through the ALPN extension.",

      fields: [

        {
          name: "Server Version",
          value: "0x0303",
          explanation:
            "The selected TLS 1.2 protocol version identifier.",
        },

        {
          name: "Selected Version",
          value: "TLS 1.2",
          explanation:
            "The protocol version selected by the server.",
        },

        {
          name: "Selected Cipher Suite",
          value:
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
          explanation:
            "The selected TLS 1.2 cipher suite uses ECDHE, RSA authentication, AES-128-GCM and SHA-256 for the TLS PRF.",
        },

        {
          name: "Selected ALPN",
          value: "h2",
          explanation:
            "HTTP/2 is selected as the application protocol.",
        },

        {
          name: "Compression Method",
          value: "null",
          explanation:
            "TLS-level compression is not enabled.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.1.3",
    },


    // ======================================
    // 3. Certificate
    // ======================================

    {
      id: 3,

      name: "Certificate",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "PLAINTEXT",

      summary:
        "The server presents its certificate chain.",

      explanation:
        "The server presents certificate metadata representing its identity and issuing certificate authority. Unlike TLS 1.3, the certificate message in this initial TLS 1.2 handshake is transmitted without encryption.",

      fields: [

        {
          name: "Certificate Subject",
          value: "www.example.com",
          explanation:
            "The identity represented by the server certificate.",
        },

        {
          name: "Subject Alternative Name",
          value: "DNS:www.example.com",
          explanation:
            "The DNS identity used for hostname matching.",
        },

        {
          name: "Public Key Algorithm",
          value: "RSA 2048",
          explanation:
            "The server certificate contains an RSA public key used for server authentication.",
        },

        {
          name: "Certificate Signature Algorithm",
          value: "sha256WithRSAEncryption",
          explanation:
            "The signature algorithm used by the issuing certificate authority.",
        },

        {
          name: "Certificate Chain",
          value: "Leaf and intermediate certificates",
          explanation:
            "The server presents its leaf certificate and issuing intermediate CA.",
        },

        {
          name: "Certificate Validation",
          value: "Successful in this simulation",
          explanation:
            "The educational scenario assumes successful certificate validation. No live verification is performed.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.2",
    },


    // ======================================
    // 4. ServerKeyExchange
    // ======================================

    {
      id: 4,

      name: "ServerKeyExchange",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "PLAINTEXT",

      summary:
        "The server presents authenticated ECDHE parameters.",

      explanation:
        "The server communicates its selected elliptic curve group and public key share. An RSA signature authenticates the server's key exchange parameters.",

      fields: [

        {
          name: "Selected Key Exchange Group",
          value: "secp256r1",
          explanation:
            "The elliptic curve group selected by the server.",
        },

        {
          name: "Key Exchange Algorithm",
          value: "ECDHE",
          explanation:
            "Ephemeral elliptic curve Diffie-Hellman.",
        },

        {
          name: "Server Public Key Share",
          value: "secp256r1 public key share",
          explanation:
            "A descriptive representation of the server's public ECDHE contribution. No actual key material is generated.",
        },

        {
          name: "Signature Scheme",
          value: "rsa_pkcs1_sha256",
          explanation:
            "RSA with SHA-256 authenticates the server's key exchange parameters.",
        },

        {
          name: "Authentication Result",
          value: "Successful in this simulation",
          explanation:
            "The scenario assumes successful verification of the server's signature.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc8422#section-5.4",
    },


    // ======================================
    // 5. ServerHelloDone
    // ======================================

    {
      id: 5,

      name: "ServerHelloDone",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "PLAINTEXT",

      summary:
        "The server completes its initial handshake messages.",

      explanation:
        "The server indicates that its initial handshake message sequence is complete. The client can now continue with its response.",

      fields: [

        {
          name: "Message Body",
          value: "Empty",
          explanation:
            "ServerHelloDone contains no handshake message body.",
        },

        {
          name: "Client Certificate Authentication",
          value: "Not requested",
          explanation:
            "This scenario does not include a CertificateRequest message.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.5",
    },


    // ======================================
    // 6. ClientKeyExchange
    // ======================================

    {
      id: 6,

      name: "ClientKeyExchange",

      sender: "CLIENT",

      receiver: "SERVER",

      protection: "PLAINTEXT",

      summary:
        "The client sends its public ECDHE contribution.",

      explanation:
        "The client responds using the elliptic curve group selected by the server. Only descriptive public metadata is represented in this simulation.",

      fields: [

        {
          name: "Key Exchange Algorithm",
          value: "ECDHE",
          explanation:
            "The negotiated ephemeral elliptic curve key exchange algorithm.",
        },

        {
          name: "Selected Key Exchange Group",
          value: "secp256r1",
          explanation:
            "The group selected in ServerKeyExchange.",
        },

        {
          name: "Client Public Key Share",
          value: "secp256r1 public key share",
          explanation:
            "A descriptive placeholder for the client's public ECDHE contribution.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc8422#section-5.7",
    },


    // ======================================
    // 7. Client ChangeCipherSpec
    // ======================================

    {
      id: 7,

      name: "ChangeCipherSpec",

      sender: "CLIENT",

      receiver: "SERVER",

      protection: "PLAINTEXT",

      summary:
        "The client activates negotiated record protection.",

      explanation:
        "The client indicates that subsequent records will use the negotiated protection parameters. ChangeCipherSpec is a separate TLS protocol message, not a handshake message type.",

      fields: [

        {
          name: "Content Type",
          value: "20",
          explanation:
            "The TLS record content type for ChangeCipherSpec.",
        },

        {
          name: "Message Direction",
          value: "Client to Server",
          explanation:
            "The client activates its outbound record protection.",
        },

        {
          name: "Next Message Protection",
          value: "Encrypted",
          explanation:
            "The following client Finished message is protected.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc5246#section-7.1",
    },


    // ======================================
    // 8. Client Finished
    // ======================================

    {
      id: 8,

      name: "Finished",

      sender: "CLIENT",

      receiver: "SERVER",

      protection: "ENCRYPTED",

      summary:
        "The client confirms handshake integrity.",

      explanation:
        "The client sends its protected Finished message. The server verifies the handshake integrity before completing its response.",

      fields: [

        {
          name: "Message Direction",
          value: "Client to Server",
          explanation:
            "The client sends the first Finished message in this full TLS 1.2 handshake.",
        },

        {
          name: "Encryption Algorithm",
          value: "AES-128-GCM",
          explanation:
            "The authenticated encryption algorithm selected by the cipher suite.",
        },

        {
          name: "Verification Result",
          value: "Successful in this simulation",
          explanation:
            "The educational scenario assumes successful handshake verification.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.9",
    },


    // ======================================
    // 9. Server ChangeCipherSpec
    // ======================================

    {
      id: 9,

      name: "ChangeCipherSpec",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "PLAINTEXT",

      summary:
        "The server activates negotiated record protection.",

      explanation:
        "The server indicates that subsequent outbound records will use the negotiated protection parameters.",

      fields: [

        {
          name: "Content Type",
          value: "20",
          explanation:
            "The TLS record content type for ChangeCipherSpec.",
        },

        {
          name: "Message Direction",
          value: "Server to Client",
          explanation:
            "The server activates its outbound record protection.",
        },

        {
          name: "Next Message Protection",
          value: "Encrypted",
          explanation:
            "The following server Finished message is protected.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc5246#section-7.1",
    },


    // ======================================
    // 10. Server Finished
    // ======================================

    {
      id: 10,

      name: "Finished",

      sender: "SERVER",

      receiver: "CLIENT",

      protection: "ENCRYPTED",

      summary:
        "The server completes the TLS handshake.",

      explanation:
        "The server sends its protected Finished message. After successful verification, the full TLS handshake is complete and protected application communication can proceed.",

      fields: [

        {
          name: "Message Direction",
          value: "Server to Client",
          explanation:
            "The server sends the final Finished message.",
        },

        {
          name: "Application Encryption",
          value: "AES-128-GCM",
          explanation:
            "The negotiated authenticated encryption algorithm.",
        },

        {
          name: "Verification Result",
          value: "Successful in this simulation",
          explanation:
            "The scenario assumes successful verification of the server's Finished message.",
        },

        {
          name: "Handshake Status",
          value: "Complete",
          explanation:
            "The simulated full TLS 1.2 handshake has completed.",
        },

      ],

      rfcReference:
        "https://www.rfc-editor.org/rfc/rfc5246#section-7.4.9",
    },

  ],

};
