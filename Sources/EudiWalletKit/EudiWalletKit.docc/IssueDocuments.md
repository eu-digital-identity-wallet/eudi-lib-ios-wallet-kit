# Issue documents using OpenID4VCI

The library provides the functionality to issue documents using OpenID4VCI. 

To issue a document
using this functionality, EudiWallet must be property initialized. 
If ``userAuthenticationRequired`` is true, user authentication is required. The authentication prompt message has localisation key "issue_document".
After issuing a document, the document data and corresponding private key are stored in the wallet storage.

### Credential proof policy

By default, ``OpenId4VciConfiguration`` uses the HAIP-compliant credential proof policy and accepts only attested proofs. To interoperate with an issuer that requires a plain JWT proof without key attestation, set ``OpenId4VciConfiguration/allowPlainJwtProof`` to `true` for that issuer:

```swift
let config = OpenId4VciConfiguration(
  credentialIssuerURL: "https://issuer.example.com",
  clientId: "my-wallet",
  allowPlainJwtProof: true
)
```

Enabling this flag accepts all supported proof types using ES256, ES384, or ES512. Leave it disabled unless plain JWT proof support is required.

When the issuer offers both attestation and plain JWT proofs, the wallet prefers attestation. If key attestation cannot be obtained, it retries proof generation with the same credential keys using plain JWT proofs, provided this flag is enabled and the issuer’s JWT proof type does not require key attestation. Cancellation and credential request failures do not trigger this fallback.

### Issue document by docType or credential configuration identifier

When the document docType to be issued use the `issueDocuments(issuerName:docTypeIdentifiers:credentialOptions:keyOptions:promptMessage:)` method.

* Currently, only mso_mdoc and sd_jwt formats are supported

The method returns an ``IssuerResponse`` containing the issued documents together with the issuer registration policy and any warnings produced when registration certificate validation is enabled (see <doc:RegistrationCertificate>).

The following example shows how to issue an EUDI Personal ID document using OpenID4VCI:

```swift
do {
  let credentialOptions = CredentialOptions(credentialPolicy: .oneTimeUse, batchSize: 5)
  let keyOptions = KeyOptions(secureAreaName: "SecureEnclave")
  let response = try await userWallet.issueDocuments(
    issuerName: "eudi_pid_issuer",
    docTypeIdentifiers: [.msoMdoc(docType: EuPidModel.euPidDocType)],
    credentialOptions: credentialOptions,
    keyOptions: keyOptions
  )
  // documents (response.documents) have been added to wallet storage, you can display them
}
catch {
  // display error
}
```

You can also issue a document by passing a configuration identifier. The configuration identifiers can be retrieved from the issuer's metadata using the `getIssuerMetadata(issuerName:)` method.

```swift
// Get issuer metadata for a specific issuer
let metadata = try await wallet.getIssuerMetadata(issuerName: "eudi_pid_issuer")
// Use configuration identifier
let credentialOptions = CredentialOptions(credentialPolicy: .oneTimeUse, batchSize: 5)
let keyOptions = KeyOptions(secureAreaName: "SecureEnclave")
let response = try await userWallet.issueDocuments(
  issuerName: "eudi_pid_issuer",
  docTypeIdentifiers: [.identifier("eu.europa.ec.eudi.pid_vc_sd_jwt")],
  credentialOptions: credentialOptions,
  keyOptions: keyOptions
)
let doc = response.documents.first
```

For SD-JWT credentials, use `.sdJwt(vct:)`:

```swift
let response = try await userWallet.issueDocuments(
  issuerName: "eudi_pid_issuer",
  docTypeIdentifiers: [.sdJwt(vct: "eu.europa.ec.eudi.pid_vc_sd_jwt")],
  credentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1),
  keyOptions: KeyOptions(secureAreaName: "SecureEnclave")
)
let doc = response.documents.first
```

### Issue multiple documents

You can issue multiple documents in a single operation using the `issueDocuments(issuerName:docTypeIdentifiers:credentialOptions:keyOptions:)` method:

```swift
do {
  let credentialOptions = CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1)
  let keyOptions = KeyOptions(secureAreaName: "SecureEnclave")
  let response = try await wallet.issueDocuments(
    issuerName: "eudi_pid_issuer",
    docTypeIdentifiers: [
       .identifier("eu.europa.ec.eudi.pid_mdoc"),
       .identifier("eu.europa.ec.eudi.pid_vc_sd_jwt")
    ],
    credentialOptions: credentialOptions,
    keyOptions: keyOptions
  )
  // All returned documents (response.documents) have been added to wallet storage.
  for failure in response.failures {
    print("Not issued: \(failure.configurationIdentifier): \(failure.error.localizedDescription)")
  }
}
catch {
  // display error
}
```

This method efficiently issues multiple documents from the same issuer by creating a single credential offer with all requested document types.

If one credential configuration fails, the other issuance tasks continue. `response.documents` contains the documents already saved in the wallet, and `response.failures` identifies each failed configuration with its document type (or VCT) and original error. Run post-issuance registration for the returned documents and retry only the failed configurations to avoid duplicates.

Setup and authorization failures still throw. If every issuance task fails, the original error for the first requested configuration is thrown. Callers using `OpenId4VciService` directly can use `issueDocumentsWithResults` to receive the same per-configuration results; the existing `issueDocuments` method continues to return the successfully stored documents.


#### Get Default Credential Options

You can retrieve issuer-recommended credential options before issuing:

```swift
let defaultOptions = try await wallet.getDefaultCredentialOptions(
  issuerName: "eudi_pid_issuer",
  docTypeIdentifier: .msoMdoc(docType: EuPidModel.euPidDocType)
)
```

### Credential Reuse Policy Precedence (ETSI TS 119 472-3 / ARF Annex II) 

When an issuer publishes a `credentialReusePolicy` in its metadata, the wallet enforces that policy regardless of the `CredentialOptions` passed by the caller. Specifically:
The wallet currently supports these issuer reuse policies:

- `.limitedTime`
- `.onceOnly`
- `.rotatingBatch`

- **`credentialPolicy`** (`.oneTimeUse` / `.rotateUse`), **`batchSize`**, **`reissueTriggerUnused`**, and **`reissueTriggerLifetimeLeft`** are always derived from the issuer's published policy and override any values in the caller-supplied `CredentialOptions`.
- When no issuer reuse policy exists (the issuer metadata contains no `credentialReusePolicy`), the caller's `CredentialOptions` are used as-is.

```
### Resolving Issuer Registration

Use ``EudiWallet/resolveIssuerRegistration(issuerName:credentialConfigurationIds:)`` to check whether an issuer is registered for a given set of credential types **before** starting an issuance flow. This avoids issuing a document only to discover afterwards that the issuer's registration certificate does not cover the requested credential type.

The method returns an ``IssuerResponse`` with an empty `documents` array, containing the decoded ``WrpRegistrationPolicy`` and any ``RegistrationPolicyViolation`` entries. See <doc:RegistrationCertificate> for details on interpreting the result.

```swift
let result = try await wallet.resolveIssuerRegistration(
    issuerName: "eudi_pid_issuer",
    credentialConfigurationIds: ["eu.europa.ec.eudi.pid_mdoc"]
)
if let policy = result.wrpIssuerPolicy {
    // Show issuer info: policy.name, policy.country
}
if let warnings = result.wrpIssuerWarnings, !warnings.isEmpty {
    // The issuer registration has issues — inspect violations before proceeding
}
```

### Resolving Credential offer

The library provides the `resolveOfferUrlDocTypes(offerUri:authFlowRedirectionURI:)` method that resolves the credential offer URI.
The method returns the resolved ``OfferedIssuanceModel`` object that contains the offer's data (offered document types, issuer name, grants, and transaction code specification for pre-authorized flow). When registration certificate validation is enabled (``OpenId4VciConfiguration/validateRegistrationCertificate``), the model also includes:

- ``OfferedIssuanceModel/wrpVciRegistrationPolicy`` — the parsed issuer registration policy decoded from the WRPRC.
- ``OfferedIssuanceModel/wrpVciWarnings`` — validation warnings keyed by credential configuration identifier; the empty key holds request-wide warnings. `nil` when validation is not enabled.

The offer's data can be displayed to the user, including issuer registration information and any warnings, before proceeding to issuance. See <doc:RegistrationCertificate> for details.

When a pre-registered issuer can be resolved from `offerUri`, the method uses that issuer's ``OpenId4VciConfiguration/issuerMetadataPolicy``.

The following example shows how to resolve a credential offer:

```swift
 func resolveOfferUrlDocTypes(offerUri: String, authFlowRedirectionURI: URL?) async throws -> OfferedIssuanceModel {
    return try await wallet.resolveOfferUrlDocTypes(
      offerUri: offerUri,
      authFlowRedirectionURI: authFlowRedirectionURI
    )
  }
```

After user acceptance of the offer, the selected documents can be issued using the `issueDocumentsByOfferUrl(offerUri:docTypes:txCodeValue:promptMessage:configuration:)` method.
The `txCodeValue` parameter is not used in the case of the authorization code flow.
The method returns an ``IssuerResponse`` containing the issued documents together with the issuer registration policy and any warnings produced when registration certificate validation is enabled (see <doc:RegistrationCertificate>).

The following example shows how to issue documents by offer URL:

Supply the DER-encoded LoTE signer or issuing CA certificates as `loteSignerTrustAnchors` (`[Data]`). For the EUDI reference environment, use the `pidissuerca02_eu.der` development CA.

```swift

let config = OpenId4VciConfiguration(
  credentialIssuerURL: "https://issuer.example.com",
  clientId: "my-wallet",
  issuerMetadataPolicy: issuerMetadataPolicy
)

let trustConfig = TrustConfiguration(trustSource: .etsi(.eudiRef(loteSignerTrustAnchors: loteSignerTrustAnchors)), fallbackTrustSource: nil)
let wallet = try EudiWallet(
  eudiWalletConfig: EudiWalletConfiguration(),
  trustConfig: trustConfig,
  openID4VciConfigurations: ["trusted_issuer": config]
)

// Resolve the offer to get document models with recommended credential options
let offer = try await wallet.resolveOfferUrlDocTypes(offerUri: offerUrl, authFlowRedirectionURI: nil)

// Use the offered documents as-is with recommended settings, or customize them
let customizedDocTypes = offer.docModels.map { docModel in
  // You can customize credential options (batch size, credential policy)
  docModel.copy(
    credentialOptions: CredentialOptions(credentialPolicy: .oneTimeUse, batchSize: 2),
    keyOptions: KeyOptions(secureAreaName: "SecureEnclave")
  )
}

// Issue with customized settings
let newDocs = try await wallet.issueDocumentsByOfferUrl(
  offerUri: offerUrl,
  docTypes: customizedDocTypes,
  txCodeValue: txCode
)
```


### Authorization code flow

For the authorization code flow to work, the redirect URI must be specified via the `authFlowRedirectionURI` parameter of ``OpenId4VciConfiguration``.
The user is redirected in an authorization web view to the issuer's authorization endpoint. After the user authenticates and authorizes the request, the issuer redirects the user back to the application with an authorization code. The library exchanges the authorization code for an access token and issues the document.

Use ``OpenId4VciConfiguration/authResponseIssChecking`` to control validation of the authorization response `iss` parameter (RFC 9207). The default, `.never`, skips validation. With `.ifSupported`, `iss` is required when the authorization server advertises support, and any received `iss` must match the server's issuer. With `.required`, issuance also fails if the server does not advertise support.

```swift
let config = OpenId4VciConfiguration(
    credentialIssuerURL: "https://issuer.example",
    clientId: "wallet-client",
    authResponseIssChecking: .required
)
```

#### Client-driven web authorization

By default the library presents the authorization flow in an `ASWebAuthenticationSession`. An application can take over this step by providing its own ``AuthorizationFlowHandler`` in the ``OpenId4VciConfiguration/authorizationFlowHandler`` property. The handler receives the authorization URL and the configured redirect URI, presents the authorization flow however it wants (external browser, `SFSafariViewController`, or in any other custom way) and returns the full redirect URL once the authorization server redirects back. The redirect URL may alternatively contain a presentation request in case of <doc:IssueDocuments#Dynamic-issuance>.

#### Cancelling issuance when another offer arrives

Keep the issuance task in the object that coordinates credential offers. When a new QR code or deep link replaces the current offer, call `cancelCurrentIssuance()` before resolving and displaying the new offer. Call `issueAcceptedOffer` after the user approves that offer, passing the selected documents and any transaction code.

```swift
final class OfferIssuanceCoordinator {
    private let wallet: EudiWallet
    private var issuanceTask: Task<Void, Never>?

    func issueAcceptedOffer(offerURI: String, docTypes: [OfferedDocModel], txCode: String? = nil, onCompletion: @escaping (Result<IssuerResponse, Error>) -> Void) {
        issuanceTask?.cancel()
        issuanceTask = Task { [weak self, wallet] in
            let result: Result<IssuerResponse, Error>
            do {
                try Task.checkCancellation()
                let response = try await wallet.issueDocumentsByOfferUrl(
                    offerUri: offerURI,
                    docTypes: docTypes,
                    txCodeValue: txCode
                )
                result = .success(response)
            } catch {
                result = .failure(error)
            }
            guard !Task.isCancelled, let self else { return }
            self.issuanceTask = nil
            if case .failure(let error) = result, error is CancellationError { return }
            onCompletion(result)
        }
    }
}
```

The default handler dismisses its browser when the issuance task is cancelled. It also dismisses an active default authorization when a new one starts and ends the previous authorization with `CancellationError`. The example suppresses results from cancelled tasks so a previous offer cannot update the new offer's screen. A custom ``AuthorizationFlowHandler`` is responsible for dismissing its own browser and completing the authorization when its task is cancelled.

### Pre-Authorization code flow

When Issuer supports the pre-authorization code flow, the resolved offer will also contain the corresponding
information. The ``OfferedIssuanceModel/grants`` field exposes whether the offer includes `authorization_code`, `pre-authorized_code`, or both. When a transaction code is required, the `txCodeSpec` field in the ``OfferedIssuanceModel`` object will contain:

- The input mode, whether it is NUMERIC or TEXT
- The expected length of the input
- The description of the input

From the user's perspective, the application must provide a way to input the transaction code.

After user acceptance of the offer, the selected documents can be issued using the `issueDocumentsByOfferUrl(offerUri:docTypes:txCodeValue:promptMessage:configuration:)` method.
When the transaction code is provided, the issuance process can be resumed by calling the above-mentioned method and passing the transaction code in the `txCodeValue` parameter.

### Dynamic issuance

Wallet kit supports the Dynamic [PID based issuance](https://github.com/eu-digital-identity-wallet/eudi-wallet-product-roadmap/issues/82)

After calling `issueDocuments(issuerName:docTypeIdentifiers:credentialOptions:keyOptions:promptMessage:)` or `issueDocumentsByOfferUrl(offerUri:docTypes:txCodeValue:promptMessage:configuration:)` the wallet application need to check if the doc is pending and has an `authorizePresentationUrl` property. If the property is present, the application should perform the OpenID4VP presentation using the presentation URL. On success, the `resumePendingIssuance(issuerName:pendingDoc:webUrl:credentialOptions:keyOptions:)` method should be called with the authorization URL provided by the server.

```swift
if let urlString = newDocs.documents.last?.authorizePresentationUrl { 
	// perform openid4vp presentation using the urlString 
	// on success call resumePendingIssuance using the authorization url
	let resumedDoc = try await wallet.resumePendingIssuance(
		issuerName: "eudi_pid_issuer",
		pendingDoc: pendingDocument,
		webUrl: authorizationURL,
		credentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1),
		keyOptions: KeyOptions(secureAreaName: "SecureEnclave")
	)
}
```

#### Deferred Issuance

For deferred document issuance, use the `requestDeferredIssuance(issuerName:deferredDoc:credentialOptions:keyOptions:)` method:

```swift
let issuedDoc = try await wallet.requestDeferredIssuance(
	issuerName: "eudi_pid_issuer",
	deferredDoc: deferredDocument,
	credentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1),
	keyOptions: KeyOptions(secureAreaName: "SecureEnclave")
)
```

### Document Reissuance

Use the `reissueDocument(documentId:credentialOptions:keyOptions:promptMessage:backgroundOnly:)` method to reissue an existing document using previously stored issuance metadata and authorization data. The method returns an ``IssuerResponse`` containing the reissued document along with the WRPRC policy and any registration violations.

- Retrieves the document's metadata from storage and resolves the appropriate OpenID4VCI service via the credential issuer identifier.
- If persisted authorization data is available, it is forwarded to the service to avoid re-authentication.
- Falls back to the original issuance metadata for `credentialOptions` and `keyOptions` when not explicitly provided.
- When `backgroundOnly` is set to `true`, reissuance only proceeds if stored authorization data is available. If no stored authorization exists, an error is thrown. This is useful for automatic credential refresh without user interaction.

```swift
// Interactive reissuance (default) - may prompt the user for authentication
let reissued = try await wallet.reissueDocument(
    documentId: existingDocument.id,
    credentialOptions: credentialOptions,  // optional, defaults to original
    keyOptions: keyOptions,                // optional, defaults to original
)

// Background reissuance - only succeeds if stored authorization exists
let reissued = try await wallet.reissueDocument(
    documentId: existingDocument.id,
    backgroundOnly: true,
)
```

#### Authorization lifetime

A reissuance that refreshes the stored tokens gets new credentials under the same authorization. Use `getAuthorizationLifetime(documentId:)` to read when that authorization was obtained and, if the issuer sent `authorization_expires_in` in the token response, when it ends. The lifetime is kept when the document is reissued, or its deferred credential is fetched, with refreshed tokens, and is replaced only when the issuer authorizes again. It is `nil` for documents issued without a refresh token and for documents stored before the lifetime was kept.

```swift
if let lifetime = try await wallet.getAuthorizationLifetime(documentId: document.id) {
    print("Authorized on \(lifetime.issuedAt), until \(lifetime.expiresAt.map(String.init(describing:)) ?? "unknown")")
}
```
