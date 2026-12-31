import type {
  Endpoint,
  HandshakeMessage,
  HandshakeScenario,
} from "../types/handshake";

import type {
  NegotiationCategory,
  NegotiationParameter,
  NegotiationResult,
  NegotiationStatus,
} from "../types/negotiation";


// ==========================================
// 1. MESSAGE EXTRACTION
// ==========================================

function getMessage(
  scenario: HandshakeScenario,
  messageName: string,
  sender: Endpoint
): HandshakeMessage | undefined {

  return scenario.messages.find(
    message =>
      message.name === messageName &&
      message.sender === sender
  );

}


function getMessageField(
  message: HandshakeMessage | undefined,
  fieldName: string
): string | null {

  return message?.fields.find(
    field => field.name === fieldName
  )?.value ?? null;

}


function getFieldValue(
  scenario: HandshakeScenario,
  messageName: string,
  sender: Endpoint,
  fieldName: string
): string | null {

  return getMessageField(
    getMessage(
      scenario,
      messageName,
      sender
    ),
    fieldName
  );

}


// ==========================================
// 2. OFFERED VALUES
// ==========================================

function parseOfferedValues(
  value: string | null
): string[] {

  if (!value) {
    return [];
  }

  return [
    ...new Set(
      value
        .split(",")
        .map(item => item.trim())
        .filter(item => item.length > 0)
    ),
  ];

}


// ==========================================
// 3. KEY SHARE GROUP EXTRACTION
// ==========================================

function parseKeyShareGroups(
  value: string | null
): string[] {

  return parseOfferedValues(value)
    .map(item =>
      item
        .replace(/\s+public key share$/i, "")
        .trim()
    )
    .filter(item => item.length > 0);

}


// ==========================================
// 4. NEGOTIATION STATUS
// ==========================================

function determineStatus(
  offered: string[],
  selected: string | null
): NegotiationStatus {

  if (offered.length === 0 || !selected) {
    return "UNKNOWN";
  }

  return offered.includes(selected)
    ? "MATCHED"
    : "MISMATCH";

}


// ==========================================
// 5. CREATE NEGOTIATION PARAMETER
// ==========================================

function createParameter(
  id: string,
  category: NegotiationCategory,
  name: string,
  offered: string[],
  selected: string | null,
  sourceMessage: string,
  explanation: string
): NegotiationParameter {

  const normalizedSelection =
    selected?.trim() || null;

  return {

    id,

    category,

    name,

    offered,

    selected: normalizedSelection,

    notSelected: normalizedSelection
      ? offered.filter(
          item => item !== normalizedSelection
        )
      : [],

    status: determineStatus(
      offered,
      normalizedSelection
    ),

    sourceMessage,

    explanation,

  };

}


// ==========================================
// 6. HELLORETRYREQUEST ANALYSIS
// ==========================================

function analyzeHelloRetryRequest(
  scenario: HandshakeScenario
): NegotiationParameter[] {

  if (scenario.version !== "TLS 1.3") {
    return [];
  }

  const retryMessages = scenario.messages.filter(
    message =>
      message.name === "HelloRetryRequest" &&
      message.sender === "SERVER"
  );

  if (retryMessages.length === 0) {
    return [];
  }


  const retry = retryMessages[0];

  const retryIndex =
    scenario.messages.indexOf(retry);


  const initialClientHello =
    scenario.messages
      .slice(0, retryIndex)
      .find(
        message =>
          message.name === "ClientHello" &&
          message.sender === "CLIENT"
      );


  const retryClientHello =
    scenario.messages
      .slice(retryIndex + 1)
      .find(
        message =>
          message.name === "ClientHello" &&
          message.sender === "CLIENT"
      );


  const finalServerHello =
    scenario.messages
      .slice(retryIndex + 1)
      .find(
        message =>
          message.name === "ServerHello" &&
          message.sender === "SERVER"
      );


  const requestedGroup = getMessageField(
    retry,
    "Requested Key Exchange Group"
  );


  const initialSupportedGroups =
    parseOfferedValues(
      getMessageField(
        initialClientHello,
        "Supported Groups"
      )
    );


  const initialKeyShareGroups =
    parseKeyShareGroups(
      getMessageField(
        initialClientHello,
        "Key Share"
      )
    );


  const retryKeyShareGroups =
    parseKeyShareGroups(
      getMessageField(
        retryClientHello,
        "Key Share"
      )
    );


  const finalSelectedGroup =
    getMessageField(
      finalServerHello,
      "Selected Key Exchange Group"
    );


  const retryCipher = getMessageField(
    retry,
    "Selected Cipher Suite"
  );


  const finalCipher = getMessageField(
    finalServerHello,
    "Selected Cipher Suite"
  );


  const requestedGroupParameter =
    createParameter(
      "hrr-requested-group",
      "KEY_EXCHANGE",
      "HRR Requested Group",
      initialSupportedGroups,
      requestedGroup,
      "HelloRetryRequest",
      "Checks whether the requested group " +
      "was included in the initial client's " +
      "supported groups."
    );


  const initialShareParameter =
    createParameter(
      "hrr-initial-key-share",
      "KEY_EXCHANGE",
      "HRR Initial Key Share Consistency",
      initialKeyShareGroups,
      requestedGroup,
      "HelloRetryRequest",
      "For a group-based retry, the requested " +
      "group must not already have a key share " +
      "in the initial ClientHello."
    );


  initialShareParameter.status =
    !requestedGroup ||
    initialKeyShareGroups.length === 0
      ? "UNKNOWN"
      : initialKeyShareGroups.includes(
          requestedGroup
        )
        ? "MISMATCH"
        : "MATCHED";


  const retryShareParameter =
    createParameter(
      "hrr-retry-key-share",
      "KEY_EXCHANGE",
      "HRR Retry Key Share",
      retryKeyShareGroups,
      requestedGroup,
      "ClientHello (Retry)",
      "Checks whether the second ClientHello " +
      "contains a key share for the requested " +
      "group."
    );


  if (
    retryKeyShareGroups.length > 1 &&
    requestedGroup
  ) {

    retryShareParameter.status = "MISMATCH";

  }


  const finalGroupParameter =
    createParameter(
      "hrr-final-group",
      "KEY_EXCHANGE",
      "HRR Final Selected Group",
      requestedGroup ? [requestedGroup] : [],
      finalSelectedGroup,
      "ServerHello",
      "Checks whether the final ServerHello " +
      "selects the group requested by " +
      "HelloRetryRequest."
    );


  const cipherParameter =
    createParameter(
      "hrr-cipher-consistency",
      "CIPHER_SUITE",
      "HRR Cipher Suite Consistency",
      retryCipher ? [retryCipher] : [],
      finalCipher,
      "ServerHello",
      "Checks whether the final ServerHello " +
      "preserves the cipher suite selected " +
      "in HelloRetryRequest."
    );


  const retryCountParameter =
    createParameter(
      "hrr-count",
      "PROTOCOL",
      "HelloRetryRequest Count",
      ["1"],
      String(retryMessages.length),
      "HelloRetryRequest",
      "TLS 1.3 permits at most one " +
      "HelloRetryRequest in a handshake."
    );


  return [

    requestedGroupParameter,

    initialShareParameter,

    retryShareParameter,

    finalGroupParameter,

    cipherParameter,

    retryCountParameter,

  ];

}


// ==========================================
// 7. MAIN NEGOTIATION ENGINE
// ==========================================

export function analyzeNegotiation(
  scenario: HandshakeScenario
): NegotiationResult {

  const parameters: NegotiationParameter[] = [];

  const isTLS13 =
    scenario.version === "TLS 1.3";


  const clientHello = getMessage(
    scenario,
    "ClientHello",
    "CLIENT"
  );


  const serverHello = getMessage(
    scenario,
    "ServerHello",
    "SERVER"
  );


  const keyExchangeMessage =
    isTLS13
      ? "ServerHello"
      : "ServerKeyExchange";


  const signatureMessage =
    isTLS13
      ? "CertificateVerify"
      : "ServerKeyExchange";


  const alpnMessage =
    isTLS13
      ? "EncryptedExtensions"
      : "ServerHello";


// ------------------------------------------
// TLS PROTOCOL VERSION
// ------------------------------------------

  parameters.push(
    createParameter(
      "protocol",
      "PROTOCOL",
      "TLS Protocol Version",

      parseOfferedValues(
        getMessageField(
          clientHello,
          "Supported Versions"
        )
      ),

      getMessageField(
        serverHello,
        "Selected Version"
      ),

      "ServerHello",

      "Compares the TLS protocol versions " +
      "advertised by the client with the " +
      "version selected by the server."
    )
  );


// ------------------------------------------
// CIPHER SUITE
// ------------------------------------------

  parameters.push(
    createParameter(
      "cipher-suite",
      "CIPHER_SUITE",
      "Cipher Suite",

      parseOfferedValues(
        getMessageField(
          clientHello,
          "Cipher Suites"
        )
      ),

      getMessageField(
        serverHello,
        "Selected Cipher Suite"
      ),

      "ServerHello",

      isTLS13

        ? "Compares offered cipher suites " +
          "with the server selection. TLS 1.3 " +
          "cipher suites specify authenticated " +
          "encryption and the associated hash."

        : "Compares offered cipher suites " +
          "with the server selection. TLS 1.2 " +
          "cipher suites generally identify " +
          "key exchange, authentication and " +
          "record protection algorithms."
    )
  );


// ------------------------------------------
// KEY EXCHANGE GROUP
// ------------------------------------------

  parameters.push(
    createParameter(
      "key-exchange",
      "KEY_EXCHANGE",
      "Key Exchange Group",

      parseOfferedValues(
        getMessageField(
          clientHello,
          "Supported Groups"
        )
      ),

      getFieldValue(
        scenario,
        keyExchangeMessage,
        "SERVER",
        "Selected Key Exchange Group"
      ),

      keyExchangeMessage,

      "Checks whether the selected key " +
      "exchange group was advertised by " +
      "the client. This does not verify " +
      "cryptographic key material."
    )
  );


// ------------------------------------------
// SERVER AUTHENTICATION SIGNATURE
// ------------------------------------------

  parameters.push(
    createParameter(
      "signature-scheme",
      "SIGNATURE_SCHEME",
      "Authentication Signature Scheme",

      parseOfferedValues(
        getMessageField(
          clientHello,
          "Signature Algorithms"
        )
      ),

      getFieldValue(
        scenario,
        signatureMessage,
        "SERVER",
        "Signature Scheme"
      ),

      signatureMessage,

      "Compares the client's advertised " +
      "signature schemes with the scheme " +
      "used for server handshake authentication. " +
      "This is separate from the certificate " +
      "authority's certificate signature."
    )
  );


// ------------------------------------------
// APPLICATION PROTOCOL
// ------------------------------------------

  parameters.push(
    createParameter(
      "alpn",
      "ALPN",
      "Application Protocol (ALPN)",

      parseOfferedValues(
        getMessageField(
          clientHello,
          "ALPN"
        )
      ),

      getFieldValue(
        scenario,
        alpnMessage,
        "SERVER",
        "Selected ALPN"
      ),

      alpnMessage,

      "Compares the application protocols " +
      "advertised by the client with the " +
      "protocol selected by the server."
    )
  );


// ------------------------------------------
// CLIENT AUTHENTICATION SIGNATURE
// ------------------------------------------

  const certificateRequest = getMessage(
    scenario,
    "CertificateRequest",
    "SERVER"
  );


  if (certificateRequest) {

    parameters.push(
      createParameter(
        "client-signature-scheme",
        "SIGNATURE_SCHEME",
        "Client Authentication Signature Scheme",

        parseOfferedValues(
          getMessageField(
            certificateRequest,
            "Signature Algorithms"
          )
        ),

        getFieldValue(
          scenario,
          "CertificateVerify",
          "CLIENT",
          "Signature Scheme"
        ),

        "CertificateVerify (Client)",

        "Compares the signature schemes " +
        "requested by the server with the " +
        "scheme used for client handshake " +
        "authentication. A matching scheme " +
        "does not prove certificate trust " +
        "or successful authentication."
      )
    );

  }


// ------------------------------------------
// HELLORETRYREQUEST
// ------------------------------------------

  parameters.push(
    ...analyzeHelloRetryRequest(scenario)
  );


// ==========================================
// 8. ANALYSIS STATISTICS
// ==========================================

  const matchedParameters =
    parameters.filter(
      parameter =>
        parameter.status === "MATCHED"
    ).length;


  const mismatchedParameters =
    parameters.filter(
      parameter =>
        parameter.status === "MISMATCH"
    ).length;


  const unknownParameters =
    parameters.filter(
      parameter =>
        parameter.status === "UNKNOWN"
    ).length;


// ==========================================
// 9. STRUCTURED RESULT
// ==========================================

  return {

    scenarioId: scenario.id,

    source: scenario.source,

    parameters,

    totalParameters: parameters.length,

    matchedParameters,

    mismatchedParameters,

    unknownParameters,

  };

}
