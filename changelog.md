## v1.4.3

- Handle an issued SD-JWT VC without `x5c` as an issuer trust failure: `.trustError` under `.enforce`, a logged warning under `.warning`. Add `TrustConfiguration.sdJwtMetadataKeyIssuers`, empty by default, to list per doc type the credential issuers that may sign with a key from their JWT VC Issuer Metadata.
- When the wallet cannot satisfy an OpenID4VP query, preserve the query error (such as `.credentialNotFound`) even when the verifier presents a registration certificate. The verifier receives `access_denied` instead of `invalid_request`. The registration validator records an `.other` warning when it cannot check the request scope ([#652](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/652)).

## v1.4.1

- Offer SD-JWT credentials without an `exp` claim for presentation while they have uses remaining ([#648](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/648)).

## v1.4.0

- Add SwiftPM traits for OpenID4VCI issuance (`openid4vci`) and OpenID4VP remote presentation (`openid4vp`). Both are enabled by default. Storage, document status checks and BLE presentation remain available with both disabled.

## v1.3.4

- Prepare documents concurrently for OpenID4VP so a secure area can request user approval once for all signatures. Preserve the order of the results.
- `deleteDocument(id:status:)` removes a pending document, which is kept in memory only, without calling the storage service. Deleting pending documents no longer logs a `credentialDeletion` transaction.

## v1.3.3

- Refresh issued document models when the stored document IDs change. Check expiry for single credentials as well as batches and limit consent to documents with transfer data. This version also excluded credentials without a known expiry date. See v1.4.1 for the SD-JWT fix.

## v1.3.2

- Raise `.reissuanceConfigurationMismatch` instead of `.unsupportedCredentialConfiguration` when the issuer's credential configuration no longer carries the document's format and type, so a caller can tell that refusal from the proof type check in `initSecurityKeys`, which keeps `.unsupportedCredentialConfiguration`. The error's `context` names the configuration and the document on either side of the check.

## v1.3.1

- Fix presentation when an issuer returns fewer credentials than requested 

## v1.3.0
- Fetch status lists for document status and WRPRC checks with the settings of the wallet's `URLSession` networking client, such as its request timeout. The URL cache and credential storage stay off. Add the `statusNetworking` parameter to `EudiWallet`, `DocumentStatusService`, `WrpVciRegistrationValidator` and `WrpVpRegistrationValidator` to set the networking explicitly, for example `NetworkingService(configuration:)`.
- Update StatiumSwift to v1.0.1

## v1.2.1

- Decode wallet relying party registration certificates when the optional `srv_description` field is absent.

## v1.2.0

- Update EudiEtsi1196x2 to v0.5.1-alpha.1

## v1.1.1

- Keep the stored document and reject reissuance if the issuer changes the credential format, mdoc document type or SD-JWT `vct`.

## v1.1.0

- Add `OpenId4VciConfiguration.rejectMissingMandatoryClaims`. When enabled, issuance fails with `.issuanceRequestFailed` if an issued mdoc or SD-JWT VC is missing a mandatory claim declared in the issuer metadata. Validation supports nested paths, including integer map keys in mdocs. The option defaults to `false`.
- Send issuance notifications after pending issuance resumes when the issuer provides a notification ID. Filter notification descriptions to the characters allowed by OpenID4VCI 1.0.

## v1.0.1

- Reject issued credentials whose mdoc document type or SD-JWT VC `vct` differs from the requested configuration. Check every credential in a batch before storage.
- Preserve requested claim paths across presentation retries and omit structural SD-JWT fields from the presented claims log.
- Populate `PresentationSession.uiError` before publishing the error status.

## v1.0.0

- Update OpenID4VCI, OpenID4VP, Wallet Storage, SD-JWT, Statium, and the ISO 18013 Data Transfer, Data Model, and Security dependencies to 1.0.0.

## v0.68.0

- Preserve the original authorization lifetime when refreshing tokens for reissuance. Expose the stored lifetime through `EudiWallet.getAuthorizationLifetime(documentId:)`.

## v0.67.1

- Fetch SD-JWT issuer metadata through the wallet's networking client.

## v0.67.0

- Add Apple unified logging through `EudiWalletConfiguration.osLogSubsystem` and support application-configured Swift Log handlers and combined file and system output.
- Honor runtime log-level changes and mark sensitive diagnostic fields as private. Keep WRP warning reason codes visible.

## v0.66.6

- Cancel an in-progress credential issuance authorization when a new authorization supersedes it.

## v0.66.5

- Report an unsatisfiable request when OpenID4VP presentation-session decoding fails.
- Apply `errorDispatchPolicy` to reader-certificate guard failures.

## v0.66.4

- Unlock the requested keys in a single call per secure area and initialize that path for BLE presentations.
- Update ISO 18013 Data Transfer and Security to 0.33.2 and Data Model to 0.31.0.

## v0.66.3

- Persist updated authorization when a credential remains deferred and report when mdoc trust evaluation is unavailable.

## v0.66.2

- Delay key unlocking until a presentation request arrives. Unlock the documents that match the OpenID4VP query or the document types requested over BLE.

## v0.66.1

- Use the deferred credential's issuer and saved authorization state for polling. Refresh invalid access tokens when a refresh token is available.
- Update ISO 18013 Data Transfer and Security to 0.33.1.

## v0.66.0

- Require explicit LoTE signer trust anchors when configuring the EUDI reference trust source.
- Match SD-JWT disclosure previews to the selected claims, preserve array display for terminal wildcards, and check disclosed child claims when detecting over-asking.
- Update ISO 18013 Data Transfer and Security to 0.33.0, Statium to 0.6.3, and SD-JWT to 0.15.3.

## v0.65.5

- Allow callers to pass additional parameters for OpenID4VCI authorization requests.

## v0.65.4

- Update OpenID4VCI to 0.56.2 and adapt authorization requests to its updated API.

## v0.65.3

- Omit credential payloads from issuance logs.

## v0.65.2

- Omit OAuth secrets from issuance logs.

## v0.65.1

- Update ISO 18013 Data Transfer to 0.32.2 and Security to 0.32.1.

## v0.65.0

- Match numeric SD-JWT object keys in DCQL and skip claim keys that cannot be resolved to a canonical key.
- Update ISO 18013 Data Transfer to 0.32.1.

## v0.64.0

- Update ISO 18013 Data Transfer to 0.32.0 and adjust the Xcode selection in CI.

## v0.63.8

- Handle DCQL requests containing only optional credential sets.

## v0.63.7

- Preserve the original value of the SD-JWT `sex` claim.

## v0.63.6

- Display the requested mdoc element's value in the presentation UI.

## v0.63.5

- Select compatible proof algorithms for attestation-only issuance and enforce issuer JWT algorithm constraints during plain JWT fallback.

## v0.63.4

- Validate status-list tokens using an ETSI trust context specific to the list owner.
- Update ISO 18013 Data Model to 0.30.2, Data Transfer to 0.31.0, and Security to 0.32.0.

## v0.63.3

- Fall back to plain JWT proof when key attestation is unavailable and the issuer permits it. Handle authentication cancellation during issuance.

## v0.63.2

- Update OpenID4VP to 0.44.3 for security fixes.

## v0.63.1

- Update Wallet Storage to 0.27.1 and SD-JWT to 0.15.1. Adapt the SD-JWT claims-verifier callback.
- Bind each issued credential to a distinct request key across response arrays and fail gracefully when the response cannot be matched to the keys.
- Raise the minimum Swift tools version to 6.3.3. Update ISO 18013 Data Model and Data Transfer to 0.30.1 and Security to 0.31.3.

## v0.62.2

- Reject shorter candidate claim paths when matching a longer requested path.

## v0.62.1

- Synchronize shared issuer and authorization-server metadata caches across OpenID4VCI service actors, including cache clearing.

## v0.62.0

- Support selecting multiple credentials for DCQL queries. Expose selection constraints and grouped alternatives on `DisclosedDocumentSet`, validate selections before sending, and reassign transaction data to eligible selected credentials.

## v0.61.1

- Match SD-JWT credentials against all accepted DCQL `vct` values, including when assigning transaction data.

## v0.61.0

- Remove a duplicate `authResponseIssChecking` declaration from the OpenID4VCI configuration.

## v0.60.2

- Expose `OpenId4VciConfiguration.authResponseIssChecking` to configure authorization-response issuer validation.
- Update OpenID4VCI to 0.55.7 and OpenID4VP to 0.44.2.

## v0.60.1

- Return an empty claim selection when a DCQL credential query omits its claims.
- Update ISO 18013 Data Transfer to 0.29.1.

## v0.60.0

- Allow host apps to run their own web authorization flow through `OpenId4VciConfiguration.authorizationFlowHandler`.

## v0.59.0

- Update ISO 18013 Data Transfer to 0.29.0 and Security to 0.29.1.

## v0.58.9

- Enforce reader authentication when a BLE request includes it and honor the configured BLE warning policy.

## v0.58.8

- Use the response encryption key in the OpenID4VP mdoc session transcript.

## v0.58.7

- Support per-document credential and key options through `DocumentIssuanceConfiguration`.

## v0.58.6

- Update ISO 18013 Data Transfer to 0.28.5.

## v0.58.5

- Reject OpenID4VCI authorization responses that omit the `state` parameter.

## v0.58.4

- Cache status-list tokens until their TTL or expiration ends.

## v0.58.3

- Preserve the polling interval supplied by the issuer on deferred credentials. Expose it through `WalletStorage.Document.deferredIssuanceInterval`.

## v0.58.2

- Encrypt deferred credential requests with the issuer's key when request encryption is configured.

## v0.58.1

- Expose credential issuer metadata on `OfferedIssuanceModel`.

## v0.58.0

- Return successful documents alongside per-document failures in multi-document issuance and preserve the individual failure logs.

## v0.57.4

- Evaluate status-token trust independently of reader-certificate trust.
- Update ISO 18013 Data Transfer to 0.28.4.

## v0.57.3

- Add `OpenId4VpConfiguration.jarSigningAlgorithms` to configure accepted JWS algorithms for signed request objects. The default is ES256.
- Add `OpenId4VpConfiguration.requiresJarEncryption`. Set it to `false` to allow signed, unencrypted request objects fetched by POST while retaining signature and certificate validation.
- Apply registration policy when a verifier request omits a WRPRC.
- Preserve the DPoP key across deferred issuance and allow DPoP proofs to use the client attestation key.
- Update OpenID4VP to 0.44.1, Statium to 0.6.1, and ISO 18013 Data Model, Data Transfer, and Security to 0.28.1, 0.28.3, and 0.28.4 respectively.

## v0.57.2

- Refactor serialized WRPRC decoding and share it across issuer and verifier registration validation.

## v0.57.1

- Extend OpenID4VP error feedback to verifiers for supported request-resolution failures.

## v0.57.0

- Preserve JSON value types when matching DCQL claims. Custom queryable implementations and `DefaultDcqlQueryable` now use `DCQLClaimValue` for claim values.
- Update OpenID4VP to 0.44.0.

## v0.56.9

- Update OpenID4VCI to 0.55.6.

## v0.56.8

- Enforce authentication of status-list tokens used for WRPRCs.

## v0.56.7

- Allow a custom BLE session handover value for NFC engagement.

## v0.56.6

- Cache authorization-server metadata by URL and reuse it across issuance, offer resolution, and deferred requests.

## v0.56.5

- Remove the deprecated `readerCertIssuerValid` property. Use `PresentationSession.readerAuthenticationStatus`.
- Update OpenID4VP to 0.43.3.

## v0.56.4

- Expose OpenID4VCI encryption controls through `OpenId4VciConfiguration.encryptionSupportConfig`.

## v0.56.3

- Select a valid SD-JWT issuer signing key when the credential omits `kid` and reject encryption keys identified by `kid`.

## v0.56.2

- Update ISO 18013 Data Transfer and Security to 0.28.1.

## v0.56.1

- Prefer authorization details returned by the token endpoint when building the credential request.

## v0.56.0

- Add `TrustConfiguration.readerTrustPolicy` for OpenID4VP reader access certificates. The default is `.enforce`. With `.warning`, a valid signed request with an untrusted chain can proceed with `ReaderAuthenticationStatus.authenticatedWithUntrustedCertificate`. Update exhaustive switches over this enum.
- Add `jarSigningAlg` to the preregistered verifier convenience initializer, with RS256 as the default. Remove its unused `verifierApiUri` argument and the unused `cacheIssuerMetadata` argument from `OpenId4VciConfiguration.init`.
- Update ISO 18013 Data Transfer and Security to 0.28.0.

## v0.55.0

- Support qualified electronic signature (QES) transaction data and approval requests in OpenID4VP presentations, including mdoc transaction binding.
- Add per-key proof signing for key attestation and custom client attestation proof-of-possession builders. Renew expired wallet instance attestations.
- Update OpenID4VCI to 0.55.5.

## v0.54.8

- Enforce reader authentication before sending an OpenID4VP presentation and expose the result through `PresentationSession.readerAuthenticationStatus`.

## v0.54.7

- Enforce OpenID4VP client identity checks and reject unsigned status-list JWTs.
- Use the configured client ID when creating OpenID4VCI JWT proofs.

## v0.54.6

- Allow configuration of the device signature algorithm.
- Update ISO 18013 Data Transfer and Security to 0.27.3 and Data Model to 0.27.2.

## v0.54.5

- Accept flat and nested WRPRC `srv_description` arrays. The initializer now accepts nested `srvDescriptions` while the `srvDescription` accessor returns the flattened values.
- Correct metadata handling for URL-based credential offers.

## v0.54.4

- Update OpenID4VP to 0.43.2.

## v0.54.3

- Improve URL-based credential offer fallback and preserve the underlying resolution errors.
- Update OpenID4VCI to 0.55.2, OpenID4VP to 0.43.1, and ISO 18013 Data Transfer and Security to 0.27.2.

## v0.54.2

- Update OpenID4VCI to 0.55.1.

## v0.54.1

- Record one requested attestation per document type in issuance transaction logs.
- Update ISO 18013 Data Transfer, Data Model, and Security to 0.27.1.

## v0.54.0

- Add optional Trust Mark support through `EudiWallet.trustMarkManager`, configured with static information or a dynamic `TrustMarkProvider` via `trustMarkSource`.
- Add `TrustMarkManager.getTrustMark()` to retrieve Trust Mark display resources and certification links using the wallet's networking client.
- Make `EudiWallet.extractCredentialIssuerURL(from:)` public.


## v0.53.5

- Reuse one transaction log entry for background reissuance retries of the same document. Clear requested claims when a presentation ends with `.notCompleted`.
- Update ISO 18013 Data Transfer to 0.26.2.

## v0.53.4

- Update `eudi-lib-ios-openid4vp-swift` to version 0.43.0.
- Update `eudi-lib-ios-openid4vci-swift` to version 0.55.0.
- Support and validate the RFC 9207 `iss` authorization-response parameter during credential issuance.
- Preserve credential issuer metadata failures when credential-offer resolution fails.
- Include the WRPRC `srv_description` values in presentation transaction logs.

## v0.53.3

- Reject issued SD-JWT credentials that use an unsigned, missing, symmetric, invalid, or otherwise unsupported issuer signature algorithm.
- Fix issuance transaction logs so credential identifiers contain only credentials that were actually issued.
- Update `eudi-lib-ios-statium-swift` to version 0.6.0 and use a fresh validation time for each status check.

## v0.53.2

- Add `OpenId4VpConfiguration.errorDispatchPolicy` to control which verifiers may receive protocol-level request-validation errors.
- Dispatch OpenID4VP resolution errors when dispatch details are available.
- Keep stable issuance transaction identifiers across retries and multi-credential issuance flows.

## v0.53.1

- Add issuer names and identifiers to credential deletion transaction logs.
- Resolve verifier names from the leaf access certificate instead of the certificate authority.
- Improve issuer details in issuance transaction logs.

## v0.53.0

### Transaction Logging

- Migrate issuance, presentation, and deletion logging to Statium `TransactionEntry` records.
- Record requested and presented claim paths without logging credential values or response tokens.
- Persist pending, completed, rejected, and failed presentation outcomes throughout the presentation lifecycle.
- Add issuer provider roles and validate WRPRC entitlements against PID and EAA credential classifications.

### Dependency and Platform Updates

- Raise the minimum macOS version to 15.
- Update `eudi-lib-ios-iso18013-data-transfer` to version 0.26.0.
- Update `eudi-lib-ios-openid4vci-swift` to version 0.54.1.
- Update `eudi-lib-ios-wallet-storage` to version 0.26.1.

## v0.52.1

- Update `eudi-lib-ios-openid4vp-swift` to version 0.42.0.
- Simplify redirect URI handling for rejected OpenID4VP presentations.

## v0.52.0

- Add the `OpenId4VciConfiguration.allowPlainJwtProof` flag. It defaults to `false` (HAIP-compliant attested proofs only); when enabled, issuance also accepts plain JWT proofs without key attestation using ES256, ES384, or ES512.

## v0.51.0

### Swift Data Storage

Add SwiftData storage as an alternative to the existing keychain storage service. Wallet storage can now be initialized with the primary app group container:

```swift
let storageService = try! SwiftDataStorageService(usePrimaryGroupContainer: true)
```

Or configure the SwiftData model container directly:

```swift
let modelConfiguration = ModelConfiguration(groupContainer: .identifier(Self.appGroup))
let modelContainer = try! ModelContainer(for: SwiftDataStoredDocument.self, configurations: modelConfiguration)
let storageService = SwiftDataStorageService(modelContainer: modelContainer)
```

## v0.50.0
This release fixes the multiple authentication prompt issue when EUDI Wallet is accessing the keys that are stored in the secure key storage in order to sign attestations during document issuance or presentation.
For example, during a single document issuance process user needed to enter the passcode or touch ID 4 times.
With this release, the wallet now reuses a shared local authentication context, so authentication prompt appears only once.


### Breaking Changes

- Due to metadata storage changes, existing documents should be deleted.
- Minimum version of iOS raised to 17.

## v0.40.9

- Support public OpenID4VCI clients.
- Cache resolved credential offers.

## v0.40.8

- Include WRP VP policy data in transaction logs.
- Improve relying-party name resolution and fallback handling.
- Make the VCI client ID optional for attested client IDs.

## v0.40.7

- Update `eudi-lib-ios-iso18013-data-transfer` to version 0.24.3.

## v0.40.6

- Add OAuth grants to `OfferedIssuanceModel`.

## v0.40.5

- Update `eudi-lib-ios-iso18013-data-transfer` to version 0.24.2.

## v0.40.4

- Revert the WRP registration policy intermediary multi-entry change.

## v0.40.3

- Rename `CredentialQuery.docType` to `docTypeOrVct`.
- Add the missing entitlement failure reason for presentation and registration.
- Handle absent `provides_attestations` values.

## v0.40.2

### WRP Registration Certificate Improvements

#### Resolve Issuer Registration Without Issuing

New `EudiWallet.resolveIssuerRegistration(issuerName:credentialConfigurationIds:)` method checks whether an issuer is registered for a given set of credential types before starting an issuance flow. Returns an `IssuerResponse` with an empty `documents` array, containing the decoded registration policy and any violations.

```swift
let result = try await wallet.resolveIssuerRegistration(
    issuerName: "eudi_pid_issuer",
    credentialConfigurationIds: ["eu.europa.ec.eudi.pid_mdoc"]
)
if let warnings = result.wrpIssuerWarnings, !warnings.isEmpty {
    // issuer is not registered for this credential type
}
```

#### Reissuance Returns `IssuerResponse`

`reissueDocument` now returns `IssuerResponse` instead of `WalletStorage.Document`, surfacing the WRPRC policy and any registration violations during re-issuance.

#### Typed Registration Failure Reasons

New `RegistrationPolicyViolation` struct and `RegistrationFailureReason` enum replace string-based `PolicyViolation` in all VCI registration APIs. `PresentationPolicyViolation` and `PresentationFailureReason` replace `PolicyViolation` in all VP presentation APIs. Switch on `reason` instead of string-matching:

```swift
for violation in warnings {
    switch violation.reason {
    case .expired: // handle expired certificate
    case .credentialsNotCovered(let ids): // issuer not registered for these doc types
    case .statusRevoked: // certificate revoked
    case .statusSuspended: // certificate suspended
    default: break
    }
}
```

`RegistrationFailureReason` cases: `expired`, `statusRevoked`, `statusSuspended`, `statusApplicationSpecific`, `statusMissing`, `statusRetrievalFailed`, `trustError`, `invalidType`, `payloadDecodingFailed`, `invalidCertificate`, `wrpacDecodingFailed`, `notBoundToAccessCertificate`, `accessCertificateUnavailable`, `credentialsNotCovered(credentialIds:)`, `other`.

`PresentationFailureReason` adds: `overAskedClaims(docType:claims:)`, `wrprcNotRepeated`, `wrprcMismatch`.

#### Decoded Registration Preserved on Failure

`wrpIssuerPolicy` / `wrpVciRegistrationPolicy` is now assigned before validation (expiry, status, trust) runs, so the decoded issuer identity is available even when the certificate fails validation.

### Breaking Changes

- **`reissueDocument` return type changed**: Returns `IssuerResponse` instead of `WalletStorage.Document`. Access the reissued document via `result.documents.first`.
- **`wrpIssuerWarnings` / `wrpVciWarnings` type changed**: From `[String: [PolicyViolation]]?` to `[String: [RegistrationPolicyViolation]]?` in `IssuerResponse`, `OfferedIssuanceModel`, and `OpenId4VciService`.
- **`wrpVerifierWarnings` type changed**: From `[String: [PolicyViolation]]?` to `[String: [PresentationPolicyViolation]]?` in `PresentationSession`, `PresentationService`, `DisclosedDocumentSet`, and presentation service implementations.
- **`TrustConfiguration.wrprcTrustPolicy` split**: Replaced by `wrprcVpTrustPolicy` (presentation) and `wrprcVciTrustPolicy` (issuance), both defaulting to `.enforce`.

## v0.40.1

- Update OpenID4VCI to 0.53.1.

## v0.40.0

- Send a cancellation to the verifier when the user declines a presentation and return the verifier’s redirect URL.
- Support multiple intermediaries in `WrpRegistrationPolicy`.
- Use the configured networking client to download credential display images.

## v0.39.2

- `OfferedIssuanceModel`: Add `wrpVciRegistrationPolicy: WrpRegistrationPolicy?` and `wrpVciWarnings: [String: [RegistrationPolicyViolation]]?` properties to surface the issuer's registration certificate policy and validation warnings at offer-resolution time (before issuance).

## v0.39.1

- Fix log entries overwriting each other.

## v0.39.0

- Add WRP registration certificate validation for OpenID4VCI.

## v0.38.0

- Implement OpenID4VP wallet relying party registration handling.

## v0.37.6

- Refactor document status handling to use `StatusList` instead of `StatusIdentifier` across services and models.
- Update `eudi-lib-ios-iso18013-data-transfer` to version 0.24.0.

## v0.37.5

- Update `eudi-lib-ios-openid4vci-swift` to version 0.51.0.

## v0.37.4

- Fix credential usage count logic to correctly calculate remaining usage counts.
- Update `eudi-lib-ios-wallet-storage` to version 0.23.2.

## v0.37.3

- Update `eudi-lib-ios-iso18013-data-transfer` to version 0.23.5.

## v0.37.2

- Add L2CAP PSM support in BLE device engagement QR code.
- Update `eudi-lib-ios-iso18013-data-transfer` to version 0.23.4 and `eudi-lib-ios-wallet-storage` to version 0.23.1.

## v0.37.1

- Update negative consent message to use `access_denied`.

## v0.37.0

- Add BLE transport factory support to `EudiWallet` and related services.
- Update `eudi-lib-ios-iso18013-data-transfer` to version 0.23.3.

## v0.36.2

- Fix trust error code reporting for untrusted reader certificate chains.
- Fix DCQL value matching for SD-JWT claims by extracting values from disclosures.
- Fix DCQL array query extraction in `getSdJwtPresentation`.

## v0.36.1

- Add `WebKeySet` parameter to `PreregisteredClient` initializer.
- Fix optional unwrapping of nonce in `getKeyAttestationJWT`.
- Refactor trust configuration for platform-specific support.
- Update swift-tools-version to 6.2.
- Update `eudi-lib-ios-openid4vp-swift` to version 0.35.1 and `eudi-lib-ios-iso18013-data-transfer` to version 0.23.1.

## v0.36.0

### WIA / Key Attestation Updates

- Generate a unique DPoP key-id per issuer identifier.
- Drop `jwt-without-attestation` support flag.
- Fix JWT `ProofType` with attestation issuance; create key binding for the first key only.
- Refactor `deferredCredentialUseCase` to fix response encryption handling.
- Show a friendly error in case of status check failure.
- Update `eudi-lib-ios-openid4vci-swift` to version 0.50.0.

## v0.35.2

- Fixes for ETSI trust validation.

## v0.35.1

- Make `WalletError` code mandatory.
- Populate `documentId`, `docType`, and `displayName` in `TransactionLog` for OpenID4VP and BLE flows.
- Add transaction log entry for negative consent case.

## v0.35.0

### ETSI Trusted Lists (LOTL/LOTL) Integration

Trust validation now uses ETSI Trusted Lists via `EtsiTrustManager` instead of manual root certificate arrays and `SecTrust`-based validation. A new `TrustConfiguration` struct centralises all trust-related settings and is required when initialising `EudiWallet`.

- **Issuer certificate validation** during OpenID4VCI issuance uses the configured issuer trust manager (with optional fallback trust source).
- **Reader/relying-party certificate validation** during OpenID4VP and BLE presentations uses the access trust manager (WRPAC verification context).
- **Status token signature validation** now verifies the x5c certificate chain against the trust configuration instead of ignoring signatures.
- **`statusTrustPolicy`** allows controlling trust failure behaviour specifically for status list tokens (`.enforce` or `.warning`). Defaults to `.enforce`.
- **Signed issuer metadata** is validated against the trust anchors when `requireSignedMetadata` is enabled (default).
- Per doc-type trust policy overrides are supported via `TrustConfiguration.docTypePolicies`.

### Breaking Changes

- **`EudiWallet.init` requires a new `trustConfig` parameter**: A `TrustConfiguration` instance must be supplied when creating the wallet.
- **`EudiWalletConfiguration.trustedReaderRootCertificates` removed**: Reader trust anchors are now supplied via `TrustConfiguration.accessTrustManager`.
- **`EudiWalletConfiguration.crlRevocationPolicy` removed**: Revocation handling is managed internally by the `TrustConfiguration`.

### New Types & Properties

- `TrustConfiguration` — describes trust sources, policies, clock skew, and signed metadata requirements.
- `IssuerMetadataChainTrust` — bridges `EtsiTrustManager` into the OpenID4VCI issuer metadata signature verification flow.
- `EudiWallet.trustConfig` — public property exposing the active trust configuration.

## v0.34.4

- Make `isValid` function asynchronous for certificate chain validation.
- Update `eudi-lib-ios-statium-swift` to version 0.5.0 and `eudi-lib-ios-openid4vci-swift` to version 0.41.0.

## v0.34.3

- Send single attestation proof for key batch.

## v0.34.2

- Remove `allowPresentingPartialClaims` flag.

## v0.34.1

- Refactor SD-JWT element extraction and tree building logic to filter children of requested doc-claims.
- Add `docTypeDisplayNames` parameter to `resolveDcql` method.

## v0.34.0

### Transaction Data for mso_mdoc Credentials

- Implement transaction data support for mso_mdoc credentials using DCQL.
- Change `sendResponse` method signature.
- Update `eudi-lib-ios-wallet-storage` to version 0.21.0 and `eudi-lib-ios-iso18013-data-transfer` to version 0.21.0.

## v0.33.5

- Update `eudi-lib-sdjwt-swift` to version 0.14.6.

## v0.33.4

- Add preferred response mode configuration for OpenID4VP authorization responses.

## v0.33.3

- Refactor SD-JWT validation and remove unnecessary public key retrieval during OpenID4VP presentation.

## v0.33.2

- Fix batch size handling for `limitedTime` reuse policy.
- Enhance document handling and revocation policy integration.
- Update `eudi-lib-ios-siop-openid4vp-swift` to version 0.35.0, `eudi-lib-ios-iso18013-data-transfer` to version 0.22.0, and `eudi-lib-ios-wallet-storage` to version 0.22.0.

## v0.33.1

### What's Changed

- Wire up credential issuer notification endpoint support (OpenID4VCI §11).
- Fix DPoP signing to recreate the key when an existing key is incompatible.
- Add tests for issuance notification endpoint wiring.
- Update `eudi-lib-ios-openid4vci-swift` dependency to version `0.40.0`.

## v0.33.0

### DCQL Multiple Credential Selection

DCQL query resolution now supports the `multiple` flag on credential queries and produces multiple selectable credential combinations when more than one credential matches a query.

- `resolveDcql` returns `CredentialSelectionSetOptions` (an `OrderedDictionary<String, CredentialSelectionSet>`) instead of `[String: [ClaimsQuery]]`. Each entry represents a selectable combination of credentials that satisfies the query.
- `credential_sets` with multiple options and optional sets are fully supported, including Cartesian product expansion across required and optional sets.

### Breaking Changes

- **`PresentationService.receiveRequest()` return type changed**: Returns `[UserRequestInfo]` instead of `UserRequestInfo`. Each element corresponds to a credential selection option.
- **`PresentationSession.disclosedDocuments` renamed to `disclosedDocumentSets`**: The type changed from `[DocElements]` to `[[DocElements]]` to support multiple credential selection options.
- **`PresentationSession.receiveRequest()` return type changed**: Returns `[UserRequestInfo]?` instead of `UserRequestInfo?`.
- **`OpenId4VciConfiguration.requirePAR` renamed to `parUsage`**: The type changed from `Bool` to `ParUsage`. The default value is `.required(authorizationCodeDPoPBinding: true)`.

### Dependency Updates

- Updated `eudi-lib-ios-siop-openid4vp-swift` to version 0.34.1.
- Updated `eudi-lib-ios-openid4vci-swift` to version 0.40.1.
- Updated `eudi-lib-ios-iso18013-data-transfer` to version 0.21.3.

## v0.32.1

### What's Changed

- Refactor batch size handling in `OpenId4VciService` to correctly accommodate issuer-specified limited-time reuse policy.

## v0.32.0

### Credential Reuse Policy Enforcement

Issuer-defined credential reuse policies (ETSI TS 119 472-3 / ARF Annex II) now take precedence over caller-supplied `[CredentialOptions](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-iso18013-data-model/documentation/mdocdatamodel18013/credentialoptions)`.
The wallet currently supports 3 ARF Annex II reuse methods: `.limitedTime`, `.onceOnly`, and `.rotatingBatch`.

When the issuer metadata contains a `credentialReusePolicy`, the resolved `credentialPolicy`, `batchSize`, `reissueTriggerUnused`, and `reissueTriggerLifetimeLeft` fields are always derived from that policy and override the caller's values.

This enforcement applies to all issuance entry points: `issueDocuments`, `issueDocumentsByOfferUrl`, `reissueDocument`, `requestDeferredIssuance`, and `resumePendingIssuance`.

- When ETSI TS 119 472-3 Once-Only reuse method is applied, the oneTimeUse credential policy is used.
- When ETSI TS 119 472-3 Limited-time reuse method is applied, the rotateUse credential policy is used and the batch size is set to 1.
- When ETSI TS 119 472-3 Rotating-Batch reuse method is applied, the rotateUse credential policy is used.

### API Additions

- Added `EudiWallet.getDocumentCredentialOptions(documentId:)` to retrieve persisted `CredentialOptions` from stored document metadata.

### Bug Fixes

- **`OpenId4VpService.receiveRequest()` now respects custom networking**: The `Fetcher<String>()` used to fetch the authorization request object was created without the configured `networking` session, causing errors when a custom networking implementation was set on `EudiWallet`. The fetcher is now initialized with the same `networking` instance as the rest of the VP flow.

### Breaking Changes

- **`WalletAttestationsProvider` protocol change**: The `getWalletAttestation` method signature changed:
  - **Before**: `func getWalletAttestation(key: any JWK) async throws -> String`
  - **After**: `func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String`
  - The parameter is now a `SigningKeyProxy` (from the OpenID4VCI library) instead of a plain `JWK`. Use `signingKey.getPublicJWK()` to obtain the public JWK:

```swift
func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String {
    let key = try signingKey.getPublicJWK()
    return try await attestationService.getWalletAttestation(for: key)
}
```

## v0.31.3

### What's Changed

- 393 dcql resolution fails fix.

## v0.31.2

### What's Changed

- Refactor binding key creation to include proof subject.

## v0.31.1

### What's Changed

- Append `client_id` to redirect URL in authorization code flow.

## v0.31.0

### What's Changed

- Preserve `WalletError.code` in `receiveRequest` error handling.
- Refactor wallet attestation handling and update dependencies.

### Breaking Changes

- **`WalletAttestationsProvider` protocol change**: The `getWalletAttestation` method signature changed:
  - **Before**: `func getWalletAttestation(key: any JWK) async throws -> String`
  - **After**: `func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String`
  - The parameter is now a `SigningKeyProxy` (from the OpenID4VCI library) instead of a plain `JWK`. Use `signingKey.getPublicJWK()` to obtain the public JWK:

```swift
func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String {
    let key = try signingKey.getPublicJWK()
    return try await attestationService.getWalletAttestation(for: key)
}
```

## v0.30.7

### What's Changed

- Update dependencies for `eudi-lib-ios-sdjwt-swift` and `eudi-lib-ios-openid4vci-swift`.

## v0.30.6

### What's Changed

- Update `eudi-lib-ios-iso18013-data-transfer` dependency version to `0.20.3`.

## v0.30.5

### What's Changed

- Refactor QR engagement method and update dependency.
- Fix BLE presentation to not require Face ID / Touch ID.

## v0.30.4

### What's Changed

- Update default `clientId` in `OpenId4VciConfiguration`.
- Refactor credential configuration and update dependencies.
- Fix issuing EHIC document with Kotlin issuer (configuration identifier: `urn:eudi:ehic:1:dc+sd-jwt-jws-json`).
- Set key user-presence policy by default. To avoid biometric authentication during issuing, set empty `accessControl`:

```swift
let keyOptions = KeyOptions(curve: .P256, secureAreaName: "Software", accessControl: [])
```

## v0.30.3

### What's Changed

- Fix SD-JWT array resolution to omit undisclosed elements.

## v0.30.2

### What's Changed

- Enhance deferred issuance handling.

## v0.30.1

### What's Changed

- Update `wallet-storage` dependency version to `0.20.0`.

## v0.30.0

### Usage Counter Refresh

Added ``EudiWallet/refreshUsageCounters()`` method to synchronize the wallet's cached usage counter values with the actual state on the device.

Usage counters track how many times a document can be presented (for one-time use policies). When a presentation occurs in another application (such as DC-API extension) that shares access to the secure area, the wallet's cached counters may become out of sync. This method refreshes those cached values so that the wallet displays accurate remaining presentation counts.

When a counter value changes, the corresponding document model publishes the change, allowing SwiftUI views to automatically update. The recommended approach is to refresh usage counters when your app returns to the foreground:

```swift
.onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in
    Task { try? await wallet.refreshUsageCounters() }
}
```

## v0.29.5

### What's Changed

- Expose `ConfigurationCredentialMetadata` on `OfferedDocModel`.
- Update `eudi-lib-sdjwt-swift` dependency versions (`0.14.2`, then `0.14.3`).

## v0.29.4
### Credential Display Images Downloaded at Issuance Time
- Credential background images (`backgroundImageURL`) and logo images referenced in display metadata are downloaded and stored as inline data URIs.
- This prevents the issuer from observing when a user opens their wallet or views a credential (privacy improvement) and eliminates any network latency at viewing time. If an image download fails, the original URL is preserved.

## v0.29.3
- Fixes display of portrait image in SD-JWT when it is base64-data-url

## v0.29.2
- Enhance token refresh handling in authorization and document issuance

## v0.29.1
The `bleTransferMode` property on ``EudiWallet`` controls the Bluetooth Low Energy (BLE) role used during proximity (ISO 18013-5) presentation. It can be set through ``EudiWalletConfiguration/bleTransferMode`` during initialization

## v0.29.0

### BLE Transfer Mode

You can specify ``EudiWalletConfiguration/bleTransferMode`` during initialization:

- **`.server`** (default): The holder device acts as a GATT peripheral (server), advertising and waiting for the reader to connect.
- **`.client`**: The holder device acts as a GATT central (client), scanning and connecting to the reader's peripheral.
- **`.both`**: The holder device supports both modes simultaneously and advertises both in the QR device engagement.

## v0.28.3

### Access Token Expiration Fix
- Fixed access token expiration check and token refresh reason check.

## v0.28.2

### OpenID4VCI Auto-Registration
- Added auto-registration for OpenID4VCI configuration and refactored service retrieval.

## v0.28.1

### Key Batch with Attestation
- Added `EudiWallet.createKeyBatchWithAttestation` method to create a batch of keys with a single attestation.

```swift
let result = try await wallet.createKeyBatchWithAttestation(
  issuerName: "attested_issuer",
  id: UUID().uuidString,
  credentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 2),
  keyOptions: KeyOptions(secureAreaName: SoftwareSecureArea.name, curve: .P256),
  nonce: "issuer-provided-nonce"
)

let keys = result.keys
let keyAttestationJwt = result.keyAttestation
```

## v0.28.0

### Issuer Metadata Policy and OpenID4VP v0.33.0
- Added support for issuer metadata policy in `OpenId4VciConfiguration`.
- Updated OpenID4VP dependency to v0.33.0.

```swift
let trust: CertificateChainTrust = TrustedChainValidator(iacaRoots: [eudic])
let issuerMetadataPolicy: IssuerMetadataPolicy = .requireSigned(issuerTrust: .byCertificateChain(certificateChainTrust: trust))
let config = OpenId4VciConfiguration(
    credentialIssuerURL: "https://issuer.example.com",
    clientId: "my-wallet",
    issuerMetadataPolicy: issuerMetadataPolicy
)
```

## v0.27.0

### SD-JWT Validation and Issuer Trust Verification
- Added SD-JWT validation during credential issuance.
- Enhanced issuer trust verification.

## v0.26.0

### Claim Metadata and SD-JWT Image Handling
- Enhanced claim metadata handling.
- Added processing of image data from SD-JWT claims.

## v0.25.2

### SD-JWT Claim Metadata Refinement
- Refined SD-JWT claim metadata handling to use exact claim paths for display names and mandatory status in JSON conversion.

## v0.25.1

### Access Token Reuse in Reissuance
- Access token is now reused during reissuance flows.
- Updated related dependencies.

## v0.25.0

### Background Image URL Support
- Added support for `backgroundImageURL` in credential display metadata.

## v0.24.1

### OpenID4VCI 0.35.0 and AsWebOutcome Refactor
- Updated `eudi-lib-ios-openid4vci-swift` to version 0.35.0.
- Refactored `AsWebOutcome` to use state from server.

## v0.24.0

### OpenID4VP Partial Claim Presentation
- Added `allowPresentingPartialClaims` to `OpenId4VpConfiguration` to let DCQL-based OpenID4VP presentations continue when some requested claims are missing from an otherwise matching credential.
- When enabled, unavailable claims are skipped from the disclosed claim set instead of causing DCQL resolution to fail.

```swift
let openId4VpConfig = OpenId4VpConfiguration(
    clientIdSchemes: [.x509SanDns, .x509Hash, .redirectUri],
    allowPresentingPartialClaims: true
)
```

## v0.23.7

### DPoP and Reissuance Improvements
- Added DPoP support to deferred issuance flows.
- Reissuance now always refreshes access tokens as part of the process.

## v0.23.6

### Access Token Refresh Handling
- Improved access token refresh handling.
- Updated related dependency versions to support the refreshed token flow.

## v0.23.5

### Dependency Updates
- Updated `eudi-lib-ios-siop-openid4vp-swift` to version 0.31.0.

## v0.23.4

### Transaction Logging and OpenID4VCI Enhancements
- Added transaction logging for document deletion in `EudiWallet`.
- Enhanced `OpenId4VCIService`.
- Updated `eudi-lib-ios-openid4vci-swift` to version 0.33.0.

## v0.23.3

### Issuance Logging, Error Handling, and DCQL Improvements
- Added issuance transaction logging to `OpenId4VciService`.
- Added BLE-specific error codes and mapped transfer-layer errors to `WalletError.Code`.
- Added wildcard-aware value matching for DCQL queries.
- Updated libraries and fixed `CredentialQuery`.

## v0.23.2

### Structured DCQL Error Codes
- Added structured error codes to `WalletError` for DCQL query failures.

## v0.23.1

### Background Reissuance and DPoP Propagation
- Added `backgroundOnly` parameter to `reissueDocument` method. When set to `true`, reissuance only proceeds if stored authorization data is available; otherwise it throws an error. This enables automatic credential refresh without user interaction.
- DPoP key ID is now propagated through the issuance flow and persisted in document metadata, enabling DPoP-protected refresh and reissuance flows.

```swift
let reissued = try await wallet.reissueDocument(
    documentId: existingDocument.id,
    backgroundOnly: true,                  // only reissue if stored auth exists
    credentialOptions: credentialOptions,   // optional, defaults to original
    keyOptions: keyOptions,                 // optional, defaults to original
)


// Background reissuance - only succeeds if stored authorization exists
let reissued = try await wallet.reissueDocument(
    documentId: existingDocument.id,
    backgroundOnly: true,
)

```



### KB-JWT Fix for Decentralized Identifier Scheme
- Fixed issue where KB-JWT `aud` claim used a stripped DID instead of the full `client_id` for the `decentralized_identifier` scheme. The session transcript and KB-JWT now correctly include the resolved client identifier. Fixes [#308](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/308).

### Dependency Updates
- `eudi-lib-sdjwt-swift` updated to 0.14.1
- `eudi-lib-ios-siop-openid4vp-swift` updated to 0.30.1
- `eudi-lib-ios-iso18013-data-transfer` updated to 0.11.2
- `eudi-lib-ios-statium-swift` updated to 0.4.0


## v0.23.0

### Document Reissuance
- Added `reissueDocument(documentId:credentialOptions:keyOptions:promptMessage:)` method to `EudiWallet` for reissuing an existing document using previously stored issuance metadata and authorization data.
  - Retrieves the document's metadata from storage and resolves the appropriate OpenID4VCI service via the credential issuer identifier.
  - If persisted authorization data is available, it is forwarded to the service to avoid re-authentication.
  - Falls back to the original issuance metadata for `credentialOptions` and `keyOptions` when not explicitly provided.

```swift
let reissued = try await wallet.reissueDocument(
    documentId: existingDocument.id,
    credentialOptions: credentialOptions,  // optional, defaults to original
    keyOptions: keyOptions,                // optional, defaults to original
)
```

## v0.22.0

### SD-JWT Nested Disclosure fixes
* `StorageManager.recreateSdJwtClaims` now recursively resolves nested `_sd` digest arrays in SD-JWT claims. Previously, only top-level disclosures were resolved; nested objects inside arrays (e.g., `address[0]`) retained raw `_sd` hashes instead of the actual claim values.
* SD-JWT presentations via OpenID4VP now selectively disclose only the claims requested in the DCQL query

### `StorageManager.docModels`
* `docModels` is a `@Published` property holding an array of concrete `DocClaimsModel` objects representing all issued documents currently loaded in the wallet.

## v0.21.1

* Update `eudi-lib-ios-openid4vci-swift` dependency to version 0.30.0
* Fix for issue #296

## v0.21.0

### ZKP (Zero-Knowledge Proof) Support
* Supports zero-knowledge proof generation by using a provided `ZkSystemRepository`
* Extracts ZKP specs from DCQL request.
* Tracks ZKP document IDs through presentation flow. Skip deleting credentials used as ZKP documents

### Improvements
* Add optional `zkSystemRepository: ZkSystemRepository?` parameter to `EudiWallet` initializer. When provided, it is used during the presentation flow to enable zero-knowledge proof operations. 
* Add `waitForDisconnect` method to `PresentationSession` to prevent the session from being disposed while the remote device is still connected. This method should be called after `sendResponse`. In BLE presentations, it awaits until the remote verifier disconnects; in OpenID4VP presentations, it returns immediately.
* BLE peripheral manager now uses `CBPeripheralManagerOptionShowPowerAlertKey` to automatically prompt the user to enable Bluetooth if it is turned off when starting a BLE presentation.
* `getIssuerMetadata`, `issueDocuments`, `getDefaultCredentialOptions`, `requestDeferredIssuance`, and `resumePendingIssuance` now fall back to resolving the VCI service by issuer URL when the name-based lookup fails, improving service discovery for dynamically registered issuers. Also, offer resolution was modified to register credential issuer url directly instead of host name.

### Breaking Changes

- **`EudiWalletConfiguration.trustedReaderCertificates` renamed and retyped**: The property `trustedReaderCertificates: [Data]?` has been replaced by `trustedReaderRootCertificates: [x5chain]?`. A x5chain is usually a root `SecCertificate` but may include intermediate certificates.

### Dependency Update
* Updated "eudi-lib-ios-iso18013-data-transfer" and "eudi-lib-ios-wallet-storage" package dependencies to version 0.10.0

### Refactorings
- Refactored document handling in OpenId4VP and related services to use `Document.ID` for improved type safety and clarity
- Introduce `zkpDocumentIds` property on `PresentationService` and concrete services (`BlePresentationService`, `FaultPresentationService`, `OpenId4VpService`)
  - `generateCborVpToken` now returns ZKP document IDs; `OpenId4VpService` aggregates them
  - `PresentationSession.updateKeyBatchInfoAndDeleteCredentialIfNeeded` now accepts `Document.ID`s and an optional `zkpDocumentIds` list

## v0.20.5
* Fixed bug in https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/291 when more than one identical attestation is successfully presented to the verifier. Previously, only a single entry per "type" appears in the Transactions tab.
For example, the screenshots show 2 mDL and 3 PID attestations, all successfully presented, but only 1 of each is listed in the Transactions.

* Fallback to sha-256 hashing algorithm if sd-alg does not exist by @dtsiflit in https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/293

## v0.20.4

Fixed bug when more than one identical attestation is successfully presented to the verifier. Previously, only a single entry per "type" appears in the Transactions tab.
For example, the screenshots show 2 mDL and 3 PID attestations, all successfully presented, but only 1 of each is listed in the Transactions.

## v0.20.3

* Enhance OpenID4VCI service registration with fallback to the first available configuration by @phisakel in https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/288

When the issuer doesn't match any pre-configured service, fall back to the first available service's configuration (inheriting client auth, attestation config, etc.) with the issuer URL overridden. This mirrors the Android wallet behavior where the fallback manager strategy carries over to unknown issuers.

## v0.20.2

-  Wallet storage document deletion **bug fix**

## v0.20.1

### Breaking change

`authFlowRedirectionURI` parameter added to `resolveOfferUrlDocTypes` method of `EudiWallet`

``` swift
public func resolveOfferUrlDocTypes(offerUri: String, authFlowRedirectionURI: URL?) 
```

## v0.20.0

### Dependency Update
  - Updated `eudi-lib-sdjwt-swift` to version [0.13.0](https://github.com/eu-digital-identity-wallet/eudi-lib-sdjwt-swift/releases/tag/v0.13.0)
  - Updated `eudi-lib-ios-openid4vci-swift` to version [0.20.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/releases/tag/v0.20.0)
  - Updated `eudi-lib-openid4vp-swift` to version [0.20.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vp-swift/releases/tag/v0.20.0)
  - Updated `eudi-lib-statium-swift` to version [0.3.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-statium-swift/releases/tag/v0.3.0)

### Breaking Changes

- **Swift Version Requirement**: Updated minimum Swift version to 6.2
  - Updated `Package.swift` swift-tools-version from 6.0 to 6.2

- **EudiWallet Initialization Refactoring**: Introduced `EudiWalletConfiguration` struct for consolidated wallet configuration
  - **New struct**: `EudiWalletConfiguration` consolidates all wallet-level configuration parameters:
    - `serviceName: String` - The service name for the keychain (default: "eudiw")
    - `accessGroup: String?` - The access group for keychain sharing
    - `userAuthenticationRequired: Bool` - Whether user authentication is required (default: false)
    - `trustedReaderCertificates: [Data]?` - Trusted reader certificates
    - `deviceAuthMethod: DeviceAuthMethod` - Device authentication method (default: .deviceSignature)
    - `uiCulture: String?` - UI culture for localization
    - `logFileName: String?` - Log file name for logging

  - **Updated initializer**: `EudiWallet` now takes `eudiWalletConfig: EudiWalletConfiguration` parameter instead of individual configuration parameters
  
  ```swift
  let config = EudiWalletConfiguration(
      serviceName: "my_wallet_app",
      userAuthenticationRequired: true,
      trustedReaderCertificates: certs
  )
  let wallet = try! EudiWallet(eudiWalletConfig: config)
  ```

- **Document Issuance API Changes**:
  - **Removed** single document issuance method signature that accepted individual parameters
  - Use `issueDocuments(issuerName:docTypeIdentifiers:credentialOptions:keyOptions:promptMessage:)` instead for issuing one or more documents
  
  ```swift
  let docs = try await wallet.issueDocuments(
      issuerName: "eudi_pid_issuer",
      docTypeIdentifiers: [.msoMdoc(docType: EuPidModel.euPidDocType)],
      credentialOptions: credentialOptions,
      keyOptions: keyOptions
  )
  let pidDoc = docs.first!
  ```

- **OpenId4VciConfiguration Changes**:
  - **Removed** `cacheIssuerMetadata: Bool` parameter (issuer metadata is now always cached)
 
### New Features

- **Multiple Document Issuance**: Added `issueDocuments` method for issuing multiple documents in a single operation
  - Method signature: `issueDocuments(issuerName:docTypeIdentifiers:credentialOptions:keyOptions:promptMessage:) async throws -> [WalletStorage.Document]`
  - Efficiently issues multiple documents from the same issuer by creating a single credential offer
  - Supports mixed document types (mso_mdoc and sd-jwt-vc)
  
  ```swift
  let documents = try await wallet.issueDocuments(
      issuerName: "eudi_pid_issuer",
    docTypeIdentifiers: [
       .identifier("eu.europa.ec.eudi.pid_mdoc"),
       .identifier("eu.europa.ec.eudi.pid_vc_sd_jwt")
    ],
      credentialOptions: credentialOptions,
      keyOptions: keyOptions
  )
  ```

### Bug fixes
- Fixed keys attestation (WUA)

## v0.19.4
- **Dependency Updates**:
  - Updated `eudi-lib-sdjwt-swift` to version [0.12.1](https://github.com/eu-digital-identity-wallet/eudi-lib-sdjwt-swift/releases/tag/v0.12.1)
  - Updated `eudi-lib-ios-statium-swift` to version [0.3.1](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-statium-swift/releases/tag/v0.3.1)

- **Document Status Service Enhancements**:
  - Added `clockSkew` parameter to `DocumentStatusService` initializer (default: 60 seconds) to handle time differences when validating status list tokens
  - Updated status verification to use `clockSkew` parameter for improved reliability

- **Client Attestation Refactoring**:
  - Refactored PoP (Proof-of-Possession) constructor method in `OpenId4VciConfiguration`
  - Renamed `makeDPoPConstructor` to `makePoPConstructor` and added a `PopUsage` parameter. Use attestation key options instead of DPoP-specific key options for the `.clientAttestation` case.
  
## v0.19.3
- Fixed device authentication for OpenID4VP. Session transcript calculation was fixed.

## v0.19.2
- Removed SIOPv2 support.
- Fixed OpenID4VP bug for direct post response mode.
- DCQL query handling improvements (supports claim_sets and credentials_sets).

## v0.19.1
- SD-JWT data model: Include index in path for array child elements

## v0.19.0
- **Client Attestation Support**: Added support for Wallet Instance Attestation and Wallet Unit Attestation
  - **New struct**: `KeyAttestationConfig` for configuring client attestation
    - Property `walletAttestationsProvider: WalletAttestationsProvider` - Provider for wallet and key attestations
    - Property `popKeyOptions: KeyOptions?` - Optional key options for PoP key generation
    - Property `popKeyDuration: TimeInterval?` - Optional duration for PoP JWT validity (default: 300 seconds)
  
  - **New protocol**: `WalletAttestationsProvider` with two required methods:
    - `func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String` - Obtain wallet instance attestation JWT for a given signing key (use `signingKey.getPublicJWK()` to get the public key)
    - `func getKeysAttestation(keys: [any JWK], nonce: String?) async throws -> String` - Obtain unit attestation JWT for multiple keys 

- **OpenId4VciConfiguration changes**:
  - **Removed** `client: Client` parameter
  - **Added** `clientId: String?` parameter (defaults to "wallet-dev")
  - **Added** `keyAttestationsConfig: KeyAttestationConfig?` parameter for client attestation configuration

```swift
let config = OpenId4VciConfiguration(
  credentialIssuerURL: "https://issuer.example.com",
  clientId: "my-wallet-client",
  keyAttestationsConfig: KeyAttestationConfig(
    walletAttestationsProvider: MyAttestationProvider(),
    popKeyDuration: 300
  )
)
```

## v0.18.5
- VP Handover and SessionTranscript by @craigaps 
- eudi-lib-sdjwt-swift dependency updated to version 0.10.1

## v0.18.4

### Breaking Changes to Public API

- **Client Attestation Support**: Added support for OAuth 2.0 Attestation-Based Client Authentication
  - **New struct**: `KeyAttestationConfig` for configuring client attestation
    - Property `walletAttestationsProvider: WalletAttestationsProvider` - Provider for wallet and key attestations
    - Property `popKeyOptions: KeyOptions?` - Optional key options for PoP key generation
    - Property `popKeyDuration: TimeInterval?` - Optional duration for PoP JWT validity (default: 300 seconds)
  
  - **New protocol**: `WalletAttestationsProvider` with two required methods:
    - `func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String` - Obtain wallet attestation JWT for a given signing key (use `signingKey.getPublicJWK()` to get the public key)
    - `func getKeysAttestation(keys: [any JWK], nonce: String?) async throws -> String` - Obtain key attestation JWT for multiple keys with optional nonce

- **OpenId4VciConfiguration changes**:
  - **Removed** `client: Client` parameter
  - **Added** `clientId: String?` parameter (defaults to "wallet-dev")
  - **Added** `keyAttestationsConfig: KeyAttestationConfig?` parameter for client attestation configuration

```swift
let config = OpenId4VciConfiguration(
  credentialIssuerURL: "https://issuer.example.com",
  clientId: "my-wallet-client",
  keyAttestationsConfig: KeyAttestationConfig(
    walletAttestationsProvider: MyAttestationProvider(),
    popKeyDuration: 300
  )
)
```

### Dependency Updates
- Updated `eudi-lib-ios-openid4vci-swift` to version [0.18.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/releases/tag/v0.18.0)
- Updated `eudi-lib-sdjwt-swift` to version [0.10.0](https://github.com/eu-digital-identity-wallet/eudi-lib-sdjwt-swift/releases/tag/v0.10.0)

### Internal Changes
- Enhanced DPoP constructor to support RSA keys in addition to EC keys
- Improved key management for client attestation with deterministic key ID generation

## v0.18.3

- Update eudi-lib-ios-siop-openid4vp-swift to version [0.18.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-siop-openid4vp-swift/releases/tag/v0.18.0)

## v0.18.2

- Adds `redirectUri` as part of supported `clientIdSchemes`
- Adds support for `.directPost`.

## v0.18.1

- update eudi-lib-ios-openid4vci-swift dependency to version 0.16.2
- update siop-openid4vp dependency to version 0.17.7

## v0.18.0

### Breaking Changes to Public API

- **Multi-issuer support**: All OpenID4VCI methods now require an `issuerName` parameter to support multiple issuer configurations:
  - `issueDocument(issuerName:docTypeIdentifier:credentialOptions:keyOptions:promptMessage:)` - Added `issuerName` parameter
  - `getDefaultCredentialOptions(issuerName:docTypeIdentifier:)` - Added `issuerName` parameter
  - `requestDeferredIssuance(issuerName:deferredDoc:credentialOptions:keyOptions:)` - Added `issuerName` parameter
  - `resumePendingIssuance(issuerName:pendingDoc:webUrl:credentialOptions:keyOptions:)` - Added `issuerName` parameter
  - `getIssuerMetadata(issuerName:)` - Added `issuerName` parameter
- **Initializer changes**:
  - Replaced `openID4VciIssuerUrl` and `openID4VciConfig` parameters with `openID4VciConfigurations: [String: OpenId4VciConfiguration]?`
  - Enables configuration of multiple OpenID4VCI issuers with different settings
- **Offer URL resolution**:
  - `issueDocumentsByOfferUrl(offerUri:docTypes:txCodeValue:promptMessage:configuration:)` - Added optional `configuration` parameter
- **OpenId4VCI Service registration**: New `func registerOpenId4VciServices(_ configurations: [String: OpenId4VciConfiguration])` method for dynamic issuer service registration

- **Refactoring**: Major refactoring of OpenID4VCI service architecture for improved modularity
  - **VCI Methods refactoring**: Moved credential issuance logic from `EudiWallet` into `OpenId4VciService` for better separation of concerns (commit: bfec6e5)
  - **Code organization**: Better separation between wallet-level operations and service-level OpenID4VCI protocol handling
  - **Improved maintainability**: Consolidated related functionality and reduced code duplication across components
  - **Improved thread safety**: OpenID4VCI service is now an actor

## v0.17.0

- do not fail SdJwt presentation when query is empty

## v0.16.9

- fix credential identifier issue

## v0.16.8

- Add `claims` property to `OfferedDocModel` struct

## v0.16.7

- update eudi-lib-ios-openid4vci-swift to version 0.16.1
- enhance sd-jwt parsing to support Jws Json format

## v0.16.6

- Do not send expired documents with BLE or OpenID4VP
- Fix BLE sharing issue

## v0.16.4

- Fix to show all mandatory elements of sd-jwt document during sharing
- The wallet can be configured with OpenID4VCI options including DPoP (Demonstrating Proof-of-Possession) support and key options for DPoP key generation:

```swift
// Configure OpenID4VCI with DPoP support
let openID4VciConfig = OpenId4VCIConfiguration(
    useDpopIfSupported: true,  // Enable DPoP if supported by issuer (default: true)
    dpopKeyOptions: KeyOptions(
        secureAreaName: "SecureEnclave", curve: .P256, accessControl: .requireUserPresence
    )
)
```

- **Breaking change**: Batch size and credential policy are passed with a `CredentialOptions` parameter:
  - `issueDocument(docTypeIdentifier:credentialOptions:keyOptions:promptMessage:)` 
  - `getDefaultCredentialOptions(_:)` 
  - `requestDeferredIssuance(deferredDoc:credentialOptions:keyOptions:)` 
  - `resumePendingIssuance(pendingDoc:webUrl:credentialOptions:keyOptions:)` 
  - `beginIssueDocument(id:credentialOptions:keyOptions:bDeferred:)` 

## v0.16.3
- Update eudi-lib-ios-siop-openid4vp-swift dependency to 0.17.6

## v0.16.2
- **Feature**: Added DPoP configuration support
  - Added `useDpopIfSupported` property to `OpenId4VCIConfiguration` to enable/disable DPoP usage (default: `true`)
  - Conditionally use DPoP constructor based on the `useDpopIfSupported` configuration setting
  - DPoP is now only used when both supported by the issuer and enabled in the configuration


## v0.16.1
- Fix deferred issuance bug

## v0.16.0
- **Breaking change**: Updated OpenID4VCI to version 0.16.0 with support for OpenID4VCI v1.0 specification
  - Updated `eudi-lib-ios-openid4vci-swift` from version 0.7.6 to 0.16.0
  - Implemented changes for OpenID4VCI v1.0 specification compatibility:
    - Updated deferred credential issuance handling to support new API with separate `transactionId` and `interval` parameters
    - Enhanced credential metadata access through new `ConfigurationCredentialMetadata` structure
    - Added support for new `issuanceStillPending` case in deferred credential flows
    - Improved error handling and logging for deferred credential scenarios
- Updated `eudi-lib-sdjwt-swift` from version 0.8.0 to 0.9.1

## v0.15.0
- Update dependency versions
  - Updated `eudi-lib-ios-iso18013-data-transfer` from version 0.8.0 to 0.8.1
  - Updated `eudi-lib-ios-siop-openid4vp-swift` from version 0.17.3 to 0.17.5
- Enhanced CBOR document validation
  - Perform CBOR document validation logic in `EudiWallet`, `validateIssuedDocuments` method:
  	- CBOR element digest values are compared against the digest values provided in the issuer-signed Mobile Security Object (MSO) section of the document to ensure integrity and authenticity.
	- MSO Signature is validated.
	- MSO Validity info dates are validated.
	- Doc type in MSO is the same as the doc type of the issued document.


## v0.14.9

- Add the public `OpenId4VpConfiguration(clientIdSchemes:)` initializer.

## v0.14.8
- feat: introduce OpenID4VP configuration and refactor related classes
  - Added new `OpenId4VpConfiguration` model with support for different client identifier schemes
  - Introduced `ClientIdScheme` enum supporting preregistered clients, X.509 certificate validation (SAN DNS and hash), and redirect URI validation
  - **Breaking change**: Refactored `EudiWallet` initialization and property to use a `OpenId4VpConfiguration` parameter instead of separate `verifierApiUri` and `verifierLegalName` parameters, for example: `wallet.openID4VpConfig = OpenId4VpConfiguration(clientIdSchemes: [.x509SanDns])`
  - Added convenience initializer for `PreregisteredClient` from SiopOpenID4VP library
  - Updated related services to work with the new configuration structure

## v0.14.7
- Fix: Throw error if one of the requested doc types is not present and credentialSets is nil

## v0.14.6
- Error reason [provided](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-wallet-kit/documentation/eudiwalletkit/presentationsession/uierror) when OpenID4VP response is rejected

## v0.14.5
- Fix CBOR log document claim decoding logic

## v0.14.4
- Fix transaction logs decoding

## v0.14.3
- Update eudi-lib-ios-siop-openid4vp-swift dependency to version [0.17.2](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-siop-openid4vp-swift/releases/tag/v0.17.2)

## v0.14.2
- Update eudi-lib-ios-siop-openid4vp-swift to 0.17.0 and enhance certificate verification

## v0.14.1
- Fixes bug for sd-jwt documents array values not transfered with online presentation e.g. nationalities for PID

## v0.14.0
- Updated OpenID4VP library to version [v0.16.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-siop-openid4vp-swift/releases/tag/v0.16.0) and adjusted wallet kit accordingly.

## v0.13.7

- Update ISO 18013 Data Transfer to 0.7.7.

## v0.13.6

- Update ISO 18013 Data Transfer to 0.7.6.

## v0.13.5
- Update eudi-lib-ios-openid4vci-swift to [0.15.4](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/releases/tag/v0.15.4)
- Added  property `var credentialPocily: CredentialPolicy` to `DocClaimsDecodable`
- fix for removing port from URL (issue #215)

## v0.13.4
- Update the eudi-lib-ios-siop-openid4vp-swift dependency to version 0.15.1 (JARM fix)

## v0.13.3
- Updated eudi-lib-ios-siop-openid4vp-swift library to version [v0.15.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-siop-openid4vp-swift/releases/tag/v0.15.0)
- Updated eudi-lib-ios-openid4vci-swift library to version [v0.15.2](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/releases/tag/v0.15.2)

- **Breaking change**: Removed  `EudiWallet` property`verifierRedirectUri`

## v0.13.2

### Error Handling Improvements:
- **Improved WalletError structure**: Refactored `WalletError` from enum to struct with property to support localization: `public let localizationKey: String?`.
- **Enhanced error logging**: Added `logger.error` statements before all `throw` statements across the wallet codebase to improve debugging capabilities.

## v0.13.1
- Fix for presentations based on DCQL query

## v0.13.0
- Fixed failure to issue documents with credential offer when the authorization server defined in the offer uses DPoP.
- Fixed credential offer issuance to use batch size passed to `issueDocumentsByOfferUrl`.

## v0.12.9
- Updated [eudi-lib-sdjwt-swift](https://github.com/eu-digital-identity-wallet/eudi-lib-sdjwt-swift) library to version v0.7.2
- Updated dPoP constructor logic and added RS256 algorithm

## v0.12.8

### Changes:
- `DocClaimsDecodable` has a new property `var credentialsUsageCounts: CredentialsUsageCounts?`
This property provides information about the number of remaining presentations available for a document, based on its credential policy. It is useful for documents issued with a one-time use policy, where it returns the number of remaining presentations available. For documents with a rotate-use policy, it returns nil as there's no usage limit.
- Deprecated `getCredentialsUsageCount` method in `EudiWallet`. Use the new `credentialsUsageCounts` property instead.

#### Performance Improvements:
- **Configurable metadata caching**: Added `cacheIssuerMetadata: Bool` parameter to `OpenId4VCIConfiguration` (defaults to `true`). This flag controls whether issuer metadata should be cached in memory during the session.

### Bug Fixes:
- `DocClaimsDecodable` models are backed by classes instead of structs to ensure proper reference semantics. This allows the `credentialsUsageCounts` property to be updated correctly without requiring a full reload of the document claims.
- Fixed issue with getting issuer metadata from wrong server when a url offer is used with different server than the default one.

## v0.12.7

#### DPoP updates
- Library `eudi-lib-ios-openid4vci-swift` has been updated to version 0.15.1
- DPoP constructor is always passed.

#### Performance Improvements:
- **Issuer metadata caching**: Added caching to `OpenId4VCIService.getIssuerMetadata` to improve performance by storing successful issuer metadata results in memory and avoiding redundant network requests during the same session. The cache is automatically cleared after changing issuerUrl.

#### Bug fixes:
 - When the `getCredentialsUsageCount` method is called, if the remaining count is 0, the `validUntil` property of the credential is now correctly set to `nil`.

#### Breaking Changes:

The `getDefaultKeyOptions` and `issueDocument` method signatures have been updated to accept a single `DocTypeIdentifier` parameter instead of separate `docType`, `scope`, and `identifier` parameters for improved type safety and API consistency.
The `getDefaultKeyOptions` method queries the issuer to retrieve the recommended key configuration for a specific document type identifier.
The returned KeyOptions can be used when issuing documents with `issueDocument`.

#### Before:
```swift
let keyOptions = try await wallet.getDefaultKeyOptions(docType, scope: scope, identifier: identifier)
let document = try await wallet.issueDocument(docType: docType, scope: scope, identifier: identifier, keyOptions: keyOptions)
```

#### After:
```swift
let keyOptions = try await wallet.getDefaultKeyOptions(.msoMdoc("org.iso.18013.5.1.mDL"))
let document = try await wallet.issueDocument(.msoMdoc("org.iso.18013.5.1.mDL"), keyOptions: keyOptions)
// or
let keyOptions = try await wallet.getDefaultKeyOptions(.sdJwt(vct: "urn:eudi:pid:1"))
let document = try await wallet.issueDocument(.sdJwt(vct: "urn:eudi:pid:1"), keyOptions: keyOptions)
// or
let keyOptions = try await wallet.getDefaultKeyOptions(.configurationIdentifier("eu.europa.ec.eudi.cor_mdoc"))
let document = try await wallet.issueDocument(.configurationIdentifier("eu.europa.ec.eudi.cor_mdoc"), keyOptions: keyOptions)
```

## v0.12.6
### Networking abstraction and protocol improvements

- **EudiWallet initialization parameter change**: The `urlSession` parameter has been replaced with `networking` parameter
  - Old: `urlSession: URLSession? = nil`
  - New: `networking: (any NetworkingProtocol)? = nil`
  - This allows for custom networking implementations while maintaining URLSession compatibility

#### New NetworkingProtocol
- Added `NetworkingProtocol` that abstracts network operations
  - Provides `data(from url: URL)` and `data(for request: URLRequest)` methods
  - `URLSession` conforms to `NetworkingProtocol` by default for backward compatibility

#### Internal networking improvements
- Split networking into separate VCI and VP clients:
  - `networkingVci: OpenID4VCINetworking` - For OpenID4VCI operations
  - `networkingVp: OpenID4VPNetworking` - For OpenID4VP operations
- Both networking clients wrap the provided `NetworkingProtocol` implementation

### `SecureArea` Protocol Improvements
- Added property `static var supportedEcCurves: [CoseEcCurve]`

### Bug Fixes
- Fix for issue #187
- Fix for issue #190
- Fix for issue #195
- Fix for issue: Attestation with 0 instances still triggers share flow
- Fix for issue: Expiration date shown despite no available attestations
- Fix for issue: When there is no matching attestation for BLE transfer, the QR code is still displayed.


## v0.12.5
-- Fixed redirect_uri clientId scheme handling

## v0.12.4
### `EudiWallet` property addition
- Added `verifierRedirectUri: String?` property to `EudiWallet`.
  - This property stores the OpenID4VP verifier redirect URI, used for redirectUri clients in OpenID4VP flows.

### Fix to delete one-time credentials for presented documents only
- Updated the logic to ensure that only one-time credentials for documents that have been presented are deleted.

### Fix to `issueDocumentsByOfferUrl` crash
- When multiple documents were issued many times the 'Fatal error: Unexpectedly found nil while unwrapping an Optional value' occurred.

## v0.12.3
 - Use exact versions for dependencies

## v0.12.2
 ### Modified issueDocumentsByOfferUrl method

 ```swift
	/// Issue documents by offer URI.
	/// - Parameters:
	///   - offerUri: url with offer
	///   - docTypes: offered doc models available to be issued. Contains key options (secure are name and other options)
	///   - txCodeValue: Transaction code given to user (if available)
	///   - promptMessage: prompt message for biometric authentication (optional)
	/// - Returns: Array of issued and stored documents
	public func issueDocumentsByOfferUrl(offerUri: String, docTypes: [OfferedDocModel], txCodeValue: String? = nil, promptMessage: String? = nil) async throws -> [WalletStorage.Document] {
 ```

 Example usage:

  ```swift
 // When resolving an offer, key options are now included
 let offer = try await wallet.resolveOfferUrlDocTypes(uriOffer: offerUrl)
 for docModel in offer.docModels {
	// use recommended key options or modify them
	 let docTypes = offer.docModels.map { $0.copy(keyOptions: KeyOptions(credentialPolicy: .oneTimeUse, batchSize: 2))
     // Issue with optimal settings
     let newDocs = try await wallet.issueDocumentsByOfferUrl(offerUri: offerUrl, docTypes: docTypes, txCodeValue: txCode)
 }
 ```

### `OfferedDocModel` struct enhancements

 #### Added properties:
 - `identifier: String?` - Issuer configuration identifier for the credential
 - `keyOptions: KeyOptions` - Default key options (batch size and credential policy) recommended by the issuer

 #### Updated computed property:
 - `docTypeOrVctOrScope` renamed to `docTypeOrVctOrScope` - Now returns docType, vct, or scope in priority order



## v0.12.1

 ### `EudiWallet` added method: `public func getCredentialsUsageCount(id: String) async throws -> CredentialsUsageCounts?`
 Gets a document's remaining credentials, available for presentation count
 This method retrieves usage count information for a specific document based on its credential policy.
 For documents issued with a one-time use policy, it returns the number of remaining presentations
 available. For documents with a rotate-use policy, it returns nil as there's no usage limit.

 ```swift
 if let usageCounts = try await wallet.getCredentialsUsageCount(id: documentId) {
     print("Remaining presentations: \(usageCounts.remaining) out of \(usageCounts.total)")
 } else {
     print("Document has unlimited presentations (rotate-use policy)")
 }
 ```

 ### `EudiWallet` added method: `public func getDefaultKeyOptions(_ docType: String?, scope: String?, identifier: String?) async throws -> KeyOptions`
 Get default key options (batch-size and credential policy) for a document type from the issuer.
 This method queries the issuer to retrieve the recommended key configuration for a specific document type,
 scope, or identifier. The returned KeyOptions can be used when issuing documents.

 ```swift
 let keyOptions = try await wallet.getDefaultKeyOptions(docType, scope: scope, identifier: identifier)
 let document = try await wallet.issueDocument(docType: docType, scope: scope, identifier: identifier, keyOptions: keyOptions)
 ```

 ### `OfferedDocModel` removed method: `getRemainingCredentialsCount`


## v0.12.0

### Batch issuance support
To issue multiple credentials for a document, specify the `keyOptions` parameter in the `issueDocument` method. This allows to set the `credentialPolicy` and `batchSize` options.

Example usage:
```swift
try await wallet.issueDocument(docType: nil, scope: nil, identifier: identifier, keyOptions: KeyOptions(credentialPolicy: .oneTimeUse, batchSize: 10))
```

#### Additional method
``` swift
/// Get the remaining presentations count for a document.
/// Returns: Remaining presentations count (if one-time use policy was used to issue the document, otherwise nil)
public func getRemainingCredentialsCount(id: String) async throws -> Int?
```

### SecureArea Protocol: Batch-Oriented API Changes

The `SecureArea` protocol was refactored to support batch-oriented key management and cryptographic operations. This change introduces methods for handling multiple keys at once. This affects implementors of the `SecureArea` protocol.

#### 1. Batch Operations Added

- **Key Creation:**
  - `createKeyBatch(id: String, keyOptions: KeyOptions?) async throws -> [CoseKey]`
    - Creates a batch of keys and returns their public keys.

- **Key Deletion:**
  - `deleteKeyBatch(id: String, startIndex: Int, batchSize: Int) async throws`
    - Deletes a batch of keys starting from a specific index.
  - `deleteKeyInfo(id: String) async throws`
    - Deletes key metadata for a given batch.

- **Signature and Key Agreement:**
  - `signature(id: String, index: Int, algorithm: SigningAlgorithm, dataToSign: Data, unlockData: Data?) async throws -> Data`
    - Computes a signature using a specific key in the batch.
  - `keyAgreement(id: String, index: Int, publicKey: CoseKey, unlockData: Data?) async throws -> SharedSecret`
    - Performs key agreement with a specific key in the batch.

- **Key Info:**
  - `getKeyBatchInfo(id: String) async throws -> KeyBatchInfo`
    - Returns information about a batch of keys.

- **Default Algorithm:**
  - `defaultSigningAlgorithm(ecCurve: CoseEcCurve) -> SigningAlgorithm`
    - Returns the default signing algorithm for a given curve.

#### 2. Single-Key Methods Removed

- Single-key methods `createKey`, `deleteKey`, and `getKeyInfo` were removed.


## v0.11.7

- Match nested claim metadata by the full path prefix.

## v0.11.6

- Add `vct` to the `OfferedDocModel` initializer and use it to identify offered credentials.

## v0.11.5

- Expose public initializers for `OfferedDocModel` and `OfferedIssuanceModel`. Support deleting pending documents.

## v0.11.4

- Update OpenID4VP to 0.12.0 and adapt the parsing of mdoc and SD-JWT claim paths.

## v0.11.3
- Display "Unidentified Relying Party" when reader authentication is disabled.
- Fix transactions log for verifications with DCQL queries

## v0.11.2
- Update eudi-lib-ios-siop-openid4vp-swift package dependency to version 0.11.0
- DCQL query language support

## v0.11.1
- Package updates

## v0.11.0
- Bug fixes

## v0.10.9
- Updated eudi-lib-ios-siop-openid4vp-swift library to (v0.10.1)[https://github.com/eu-digital-identity-wallet/eudi-lib-ios-siop-openid4vp-swift/releases/tag/v0.10.1]
- Updated eudi-lib-ios-statium-swift library to (v0.2.0)[https://github.com/eu-digital-identity-wallet/eudi-lib-ios-statium-swift/releases/tag/v0.2.0]
- Add Sendable conformance to TransactionLogData and PresentationLogData structs.

## v0.10.8
- Modified BLE data transfer initialisation to ensure BLE powered on before advertising UUID service and presenting QR code

## v0.10.7
### Document Status Checks
- Integration with `eudi-lib-ios-statium-swift` library for document status checks (Token Status List Specification [draft 10](https://www.ietf.org/archive/id/draft-ietf-oauth-status-list-10.html))
- Added `public func getDocumentStatus(for statusIdentifier: StatusIdentifier) async throws -> CredentialStatus` method to `EudiWallet` class.
```swift
for m in wallet.storage.docModels {
	guard let st = m.statusIdentifier else { continue }
	let status = try? await wallet.getDocumentStatus(for: st)
	// mark document according to its status as active or revoked, etc...
}


## v0.10.6
### OpenID4VCI - Draft 15
- Updated OpenID4VCI library to version [0.13.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/releases/tag/v0.13.0)
- Issuing functions updated to work with OpenID4VCI - Draft 15

### Transaction logging
- To log the transaction data, provide an implementation of the `TransactionLogger` protocol:
```swift
public actor DbTransactionLogger: TransactionLogger {
	public func log(transaction: TransactionLog) async throws {
		// Implement your logging logic here
	}
}
```

- Set the `transactionLogger` property of the `EudiWallet` instance to a `TransactionLogger` implementation instance:
```swift
wallet.transactionLogger = DbTransactionLogger()
```
- To display presented documents for a transaction, use the `parseTransactionLog` function of the `EudiWallet` instance:
```swift
let presentationData = await wallet.parseTransactionLog(transaction)
```

## v0.10.5
- Updated OpenID4VP library to version [v0.9.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-siop-openid4vp/releases/tag/v0.9.0)
- Updated OpenID4VCI library to version [0.12.3](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/releases/tag/v0.12.3)

## v0.10.4
- Support transaction data for OpenID4VP
- Fix issue #162
- Fix issue #163

## v0.10.3
- Removed `vct` from `docClaims` collection.

## v0.10.2
- Simplified OpenID4VCI configuration
```swift
wallet = try! EudiWallet(serviceName: Self.serviceName, trustedReaderCertificates: certs,
  openID4VciConfig: OpenId4VCIConfiguration(useDPoP: true), logFileName: "temp.txt", secureAreas: [mySecureArea])
```

## v0.10.1
- OpenID4VP Draft 23 support

## v0.10.0
- Fix nil DocClaim issue for request-items

## v0.9.9
- `DocPresentInfo` struct members public
- `DocClaim`: added property `path: [String]` to store the path of the claim in the document

## v0.9.8
 - sdJwt nested elements presentation
 - `DocElementsViewModel` replaced with `enum DocElements`

## v0.9.7

- Update OpenID4VCI to 0.12.1.

## v0.9.6
- OfferedIssuanceModel: Change the issuerName property to represent a friendly name instead of a URL and add a new issuerLogoUrl property

## v0.9.5
- Updated `eudi-lib-ios-openid4vci-swift` library to version [v0.12.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/releases/tag/v0.12.0)
- `openID4VciConfig` now accepts a `DPoPConstructorType`.
- Updated `eudi-lib-ios-siop-openid4vp-swift` library to version [v0.7.0](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-siop-openid4vp-swift/releases/tag/v0.7.0)
### Breaking changes
- `ElementViewModel`: removed `elementIdentifier` and `displayName` properties and added `elementPath` and `displayNames` properties:
```
/// path to locate the element
public let elementPath: [String]
// display names of the component paths
public let displayNames: [String?]
```

## v0.9.4
- Added properties to `DocClaimsDecodable` protocol: `validFrom`, `validUntil`
## v0.9.3
- Fixed bug for OpenID4VP presentation for more than 2 documents
## v0.9.2
- Fixed bugs for OpenID4VP presentation
- Added properties to `DocClaimsDecodable` protocol: `issuerDisplay`,`credentialIssuerIdentifier`, `configurationIdentifier`
## v0.9.1
- `EudiWallet`: added `uiCulture` string property for UI localization. It must be a 2-letter language code (optional)
- `EudiWallet`: added `getIssuerMetadata()` function to retrieve selected issuer's metadata
- `EudiWallet`: Issue document using either doc-type, scope or configuration identifier:  `func issueDocument(docType: String?, scope: String?, identifier: String?, promptMessage: String? = nil)`
- `WalletStorage.Document`: added `displayName` property with localized string value
- `ElementViewModel`: added `displayName` property with localized string value
- `DocMetadata`: stores all localized metadata in `display` property
- `DocClaimMetadata`: stores all localized metadata in `display` property
- Fix bug with VP presentation
## v0.9.0
### Supports issuing and display of documents with sd-jwt-vc format
- `DocClaimDecodable` protocol is supported for both mso-mdoc (cbor) and sd-jwt-vc formats
### Supports saving and retrieving issuer metadata to be used for display
- `DocClaim` struct has `docDataValue` property to store the typed value (enum with associated values) of the claim and `stringValue` property to store the string value of the claim
- `DocClaim` struct has `displayName`, `isOptional` and `valueType` properties provided by the issuer
### Updated eudi-lib-ios-openid4vci-swift to version 0.10.0
- Feature/dpop nonce
### Breaking changes
- `StorageManager` property `mdocModels` renamed to `docModels`
- `MdocDecodable` protocol renamed to `DocClaimDecodable`
- `NameValue` struct renamed to `DocClaim`
- `NameImage` struct removed

## v0.8.5

- Add `CredentialConfiguration` and reuse a single web authorization across documents in an issuance flow.

## v0.8.4

- Remove cached offer metadata after issuance.

## v0.8.3

- Wait one second for the app to return to the foreground when it is inactive.

## v0.8.2
- Update for OpenID4VCI Draft14 (eudi-lib-ios-openid4vci-swift updated to tag 0.9.0)
- Use @MainActor for issuing methods due to authentication UI

## v0.8.1
### Breaking changes
- `SecureArea` protocol static factory method added: `nonisolated public static func create(storage: any SecureKeyStorage) -> Self`
- Removed `SecureArea` protocol initializer: `init(storage: any SecureKeyStorage)` (use the static factory method instead)
- Removed property `storage` from `SecureArea` protocol

## v0.8.0
### Secure area refactoring
####  `EudiWallet` changes:
- `init` added `secureAreas`: `[SecureArea]` optional parameter (default is `["SecureEnclave", "Software"]`)
- `issueDocument`: added `keyOptions` optional parameter to specify the secure area name and other key options for the key creation
- `issueDocumentsByOfferUrl`: added `docTypeKeyOptions` optional parameter to specify the secure area name and other key options for each doc type

## v0.7.8
- `RequestItems` conforms to `Equatable` protocol

## v0.7.7
 - Fix issue [#118](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/118)
 ### Breaking changes
- `RequestItems` is now a dictionary with a key of type `String` (doc-type) and a value of type `[String: [RequestItem]]` (namespace to request items)
- `RequestItem` is a struct with the following properties: `elementIdentifier`, `intentToRetain` and `isOptional`
 ```swift
 public typealias RequestItems = [String: [String: [RequestItem]]]
```
- ElementViewModel: `public var isMandatory: Bool` is removed
- ElementViewModel: `public var isOptional: Bool` is added (opposite of `isMandatory`)

## v0.7.6

- Update OpenID4VP to 0.6.0 and adapt its configuration types. Publish wallet and storage errors on the main actor.

## v0.7.5

- Document logging configuration in the README.

## v0.7.4
- Update Package.resolved and Package.swift with new versions for openid4vci, openid4vp

## v0.7.3
- Bug fix

## v0.7.2
- Removed `@MainActor` annotation from class definitions

## v0.7.1
- Swift 6 migration

## v0.7.0
- Updated OpenID4VCI to version 0.6.0

## v0.6.9
- Fill document display name in [DocElementsViewModel](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-wallet-kit/documentation/eudiwalletkit/docelementsviewmodel/)

## v0.6.8
- Updated OpenID4VCI to version 0.5.0
- Updated OpenID4VP to version 0.4.0

## v0.6.7

### Added methods:
- `public func loadDocument(id:status:) async throws -> WalletStorage.Document?`
- `public func deleteDocument(id:status:) async throws`

### Documentation
- Updated README.md with new methods and explanations
- Added documentation using Swift-DocC (deployed [here](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-wallet-kit/documentation/eudiwalletkit/))

## v0.6.6

- Pass the stored document’s `statusDescription` to the mdoc model initializer.

## v0.6.5
### Fixes for dynamic issuance:
 - Support dynamic issuance in scoped mode
 - Remove pending document after finalizing `resumePendingIssuance`

## v0.6.4
- New wallet methods:

` public func loadAllDocuments() async throws -> [WalletStorage.Document]? `

` public func deleteAllDocuments() async throws `

` public func resumePendingIssuance(pendingDoc: WalletStorage.Document, webUrl: URL?) async throws -> WalletStorage.Document `

- Dynamic issuance handling:
After calling issueDocumentsByOfferUrl the wallet application need to check if the issuance is pending:

`if let urlString = newDocs.first?.authorizePresentationUrl { `

`	// perform openid4vp presentation using the urlString `

`	// on success call resumePendingIssuance using the url provided by the server `

## v0.6.3
- Fixed issuing error when wallet `userAuthenticationRequired` property is true

## v0.6.2
### Fix
- [Wrong text on success message after issuing a document](https://github.com/eu-digital-identity-wallet/eudi-doc-testing-application-internal/issues/7): `OfferedIssuanceModel`, `issuerName` now has only the domain
### Logging mechanism
- `EudiWallet` supports logging and retrieval of log contents

	` // If not-nil, logging to the specified log file name will be configured
	 public var logFileName: String? { didSet { try? initializeLogging() } }

	// Helper method to return a file URL from a file name.
	public static func getLogFileURL(_ fileName: String) throws -> URL?

	// Reset a log file stored in the caches directory
	public func resetLogFile(_ fileName: String) throws

	// Get the contents of a log file stored in the caches directory
	public func getLogFileContents(_ fileName: String) throws -> String
  `

## v0.6.1
- Set WalletStorage.Document displayName property when saving a document

## v0.6.0
- Update eudi-lib-ios-openid4vci-swift to version 0.4.3

## v0.5.9
- `EudiWallet` new property `public var serviceName: String`

Use a different `serviceName` than the default one if you want to store documents in a different location.
e.g. 	wallet.serviceName = "wallet_dev"

## v0.5.8
- Update eudi-lib-ios-openid4vci-swift to version [0.4.2](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/releases/tag/v0.4.2)
- New `EudiWallet` property `public var openID4VciConfig: OpenId4VCIConfig?` to pass OpenID4VCI issuer parameters
- Removed `EudiWallet` properties `var openID4VciClientId` and `var openID4VciRedirectUri`
- New `EudiWallet` property `public var modelFactory: (any MdocModelFactory.Type)?` if the UI app wants to pass a model factory type to create custom strongly-typed models. See [`MdocModelFactory`](https://eu-digital-identity-wallet.github.io/eudi-lib-ios-iso18013-data-model/documentation/mdocdatamodel18013/mdocmodelfactory) protocol for more details.

## v0.5.7
### StorageManager changes
- `loadDocuments` takes an optional `status` parameter of type `WalletStorage.DocumentStatus` (default is `issued`)
- `deleteDocuments` takes an optional `status` parameter of type `WalletStorage.DocumentStatus` (default is `issued`)
- new variable `@Published public private(set) var deferredDocuments: [WalletStorage.Document] = []` (documents that are not yet issued)
### Deferred issuance
-	Request a deferred issuance based on a stored deferred document. On success, the deferred document is updated with the issued document.
   The caller does not need to reload documents, storage manager `deferredDocuments` and `mdocModels` properties are updated.
- New function to request deferred issuance: `@discardableResult public func requestDeferredIssuance(deferredDoc: WalletStorage.Document) async throws -> WalletStorage.Document`
### Other changes
- Removed `otherModels`, `docTypes`, `documentIds` properties
- Updated eudi-lib-ios-openid4vci-swift to version [0.4.1](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-openid4vci-swift/releases/tag/v0.4.1)
- Rename `OfferedIssueModel` to `OfferedIssuanceModel`
- `EudiWallet`: added property `public var accessGroup: String?` (used for sharing keychain items between apps with the same access group)

## v0.5.6
- Update eudi-lib-ios-siop-openid4vp-swift to version 0.3.2

## v0.5.5
- Update eudi-lib-ios-openid4vci-swift to version 0.3.1

## v0.5.4
### Custom URLSession variable
- Added `public var urlSession: URLSession` variable to `EudiWallet` class. This variable can be used to set a custom URLSession for network requests. Allows for custom configuration of the URLSession, such as setting a custom timeout interval or Self-Signed certificates.

## v0.5.3
- Library updates

## v0.5.2
### Support Pre-Authorized Code Flow

The flow is supported by existing methods:

1 - An issue offer url is scanned. The following method is called: `public func resolveOfferUrlDocTypes(uriOffer: String, format: DataFormat = .cbor, useSecureEnclave: Bool = true) async throws -> OfferedIssueModel`
### (Breaking change, the return value type is `OfferedIssueModel` instead of `[OfferedDocModel]`)

2 - If `OfferedIssueModel.isTxCodeRequired` is true, the call to `issueDocumentsByOfferUrl` must include the transaction code (parameter `txCodeValue`).

- Note: for the clientId value the `EudiWallet/openID4VciClientId` is used.

## v0.5.1
### Update eudi-lib-ios-openid4vci-swift dependency to version 0.1.5

- Update eudi-lib-ios-openid4vci-swift dependency to version 0.1.5
- Fixes iOS16 offer url parsing issue

## v0.5.0
- `EuPidModel` updated with new PID docType

## v0.4.9
### Openid4VP fixes and updates

- Update eudi-lib-ios-siop-openid4vp-swift to version 0.1.1
- Fix openid4vp certificate chain verification (PresentationSession's  `readerCertIssuerValid` and `readerCertIssuer` properties)
- Add `readerLegalName` property to PresentationSession

## v0.4.8
- Update eudi-lib-ios-siop-openid4vp-swift to version 0.1.0
- Added wallet configuration parameter `public var verifierLegalName: String?` (used for Openid4VP preregistered clients)

## v0.4.7
### Update eudi-lib-ios-siop-openid4vp-swift to version 0.1.0

## v0.4.6
### Update openid4vci to version 0.1.2

## v0.4.5
### Update eudi-lib-ios-openid4vci-swift to version 0.0.9

## v0.4.4
### Breaking change - mdocModels contains not-nil items (SwiftUI breaks with nil items)
@Published public var mdocModels: [any MdocDecodable] = []

## v0.4.3
Openid4vp, BLE: Support sending multiple documents with same doc-type
- DocElementsViewModel: added `public var docId: String`
- PresentationSession / func sendResponse: itemsToSend dictionary is keyed by docId (and not docType)

## v0.4.2
Refactoring for issuing documents with IssuerSigned cbor data
### Breaking change: Document data is saved as encoded IssuerSigned cbor

## v0.4.1
OpenID4VCI: fix for filtering resolved identifiers
Support mdoc Authentication for OpenId4Vp #46

## v0.4.0
OpenID4VCI fix

## v0.3.9
OpenID4VCI: Allow partial issuing when some documents fail to issue

## v0.3.8
OpenID4VCI: Fixed issuing with https://dev.issuer.eudiw.dev

## v0.3.7
### Added functions:
/// Resolve OpenID4VCI offer URL document types. Resolved offer metadata are cached

` public func resolveOfferUrlDocTypes(uriOffer: String, format: DataFormat = .cbor, useSecureEnclave: Bool = true) async throws -> [OfferedDocModel] `

/// Issue documents by offer URI.

`public func issueDocumentsByOfferUrl(offerUri: String, docTypes: [OfferedDocModel], format: DataFormat, promptMessage: String? = nil, useSecureEnclave: Bool = true, claimSet: ClaimSet? = nil) async throws -> [WalletStorage.Document] `

### Breaking change:
 `// PresentationSession
 @Published public var deviceEngagement: String?`
    use the following code to convert to QR code image:

 `let qrImage =  DeviceEngagement.getQrCodeImage(qrCode: d)`

## v0.3.6
Updated `eudi-lib-ios-siop-openid4vp-swift` to v0.0.74
Updated `eudi-lib-ios-openid4vci-swift` to v0.0.7

## v0.3.5
Updated `eudi-lib-ios-siop-openid4vp-swift` to v0.0.73
Updated `eudi-lib-ios-openid4vci-swift` to v0.0.6

## v0.3.4
- Refactor MdocDecodable (DocType, DocumentIdentifier, createdAt),

## v0.3.3
- OpenID4VCI draft 13 support

## v0.3.2
- Internal updates for security checks

## v0.3.1
- Updated presentation definition parsing

## v0.3.0
- Updated eudi-lib-ios-siop-openid4vp-swift to 0.0.72

## v0.2.9
- Fixed mDOC authentication MAC validation error for mDL document type

## v0.2.8

- Use the certificate subject’s distinguished name to identify the OpenID4VP verifier.

## v0.2.7

- Add reader authentication for OpenID4VP and correct the displayed verifier name.

## v0.2.6

- Add an `onSuccess` callback to `sendResponse`.

## v0.2.5

- Support X.509 certificate chain verification for OpenID4VP and add the BlueECC dependency.

## v0.2.4

- Make `openID4VciRedirectUri` public.

## v0.2.3

- Support issuance with a Secure Enclave key and require user authentication during issuance.

## v0.2.2

- Create credential offers using the credential identifier.

## v0.2.1

- Add OpenID4VCI issuance by document type and format.

## v0.2.0

- Support custom presentation services. Correct the casing of known document types and refresh published state after deleting documents.

## v0.1.9

- Update ISO 18013 Data Model to 0.1.7, Security to 0.1.5 and SwiftCBOR to 0.5.0.

## v0.1.8

- Update ISO 18013 Data Model to 0.1.6.

## v0.1.7
- Added delete documents func
- Storage manager functions are now `async throws`
### MdocDataModel18013
- extractDisplayStrings is recursive (cbor elements can be dictionaries)
- NameValue: added `var children: [NameValue]` property (tree-like structure)
- MdocDecodable: added 'var displayImages: [NameImage]' property

## v0.1.6
- Add isMandatory property to DocElementsViewModel structure
- `PresentationSession` methods do not run on main actor
- `PresentationSession`: add `readerCertIssuerValid` (is verifier certificate trusted)
- `PresentationSession`: change `readerCertIssuer` (has verifier certificate common name)
- `MdocDecodable`: add extension method: `public func toJson() -> [String: Any]`

## v0.1.5

- Add `readerCertIssuerValid` and correct the reader certificate issuer shown during presentation.

## v0.1.4

- Update ISO 18013 Data Transfer and Wallet Storage to 0.1.5 and OpenID4VP to 0.0.65.

## v0.1.3

- Update package dependencies and apply the Apache 2.0 license headers.

## v0.1.2

- Use the renamed initialization keys for document data and the device private key.

## v0.1.1

- Load CBOR document data and the device private key with `getCborData`.

## v0.1.0

- Initial release of the iOS wallet library with document storage and presentation support.

## Pull requests
- Update eudi-lib-ios-openid4vci-swift to version 0.4.2 and add new properties to EudiWallet ([#86](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/86)) via [@phisakel](https://github.com/phisakel)
- Refactor to support Deferred document issuing ([#74](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/74)) via [@phisakel](https://github.com/phisakel)
- Update documentation links in README.md ([#82](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/82)) via [@phisakel](https://github.com/phisakel)
- Docs: update documentation in README.md ([#81](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/81)) via [@phisakel](https://github.com/phisakel)
- VP version 0.3.2, docs with Swift-DocC Plugin ([#80](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/80)) via [@phisakel](https://github.com/phisakel)
- Update PGP Key link ([#79](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/79)) via [@mgiakkou](https://github.com/mgiakkou)
- Update eudi-lib-ios-openid4vci-swift to version 0.3.1 ([#78](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/78)) via [@phisakel](https://github.com/phisakel)
- Allow Self-Signed SSL for OpenId4VCI and OpenId4VP ([#76](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/76)) via [@phisakel](https://github.com/phisakel)
- [fix] pre-auth fixes in libs ([#75](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/75)) via [@dtsiflit](https://github.com/dtsiflit)
- Support Pre-Authorized Code Flow - Wallet-kit (iOS) ([#72](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/72)) via [@phisakel](https://github.com/phisakel)
- Fix swift.yml ([#71](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/71)) via [@phisakel](https://github.com/phisakel)
- Credential offer URL parsing issue for iOS16 ([#69](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/69)) via [@phisakel](https://github.com/phisakel)
- Update eudi-lib-ios-iso18013-data-model and eudi-lib-ios-iso18013-data-transfer dependencies ([#68](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/68)) via [@phisakel](https://github.com/phisakel)
- Update eudi-lib-ios-siop-openid4vp-swift to version 0.1.1, fix verifier display name, valid status ([#67](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/67)) via [@phisakel](https://github.com/phisakel)
- Update eudi-lib-ios-siop-openid4vp-swift to version 0.1.0 ([#64](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/64)) via [@phisakel](https://github.com/phisakel)
- Update eudi-lib-ios-siop-openid4vp-swift to version 0.1.0 ([#64](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/64)) via [@phisakel](https://github.com/phisakel)
- Update openid4vci library to version 0.1.2 ([#62](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/62)) via [@phisakel](https://github.com/phisakel)
- Update eudi-lib-ios-openid4vci-swift to version 0.0.9 ([#61](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/61)) via [@phisakel](https://github.com/phisakel)
- Issuing - Support for credential offer ([#45](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/45)) via [@phisakel](https://github.com/phisakel)
- OpenID4VCI draft13 support ([#31](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/31)) via [@phisakel](https://github.com/phisakel)
- Simplify Storage Manager API ([#59](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/59)) via [@phisakel](https://github.com/phisakel)
- Openid4vp and BLE should support sending response with multiple documents of the same doc-type (iOS) ([#56](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/56)) via [@phisakel](https://github.com/phisakel)
- Refactor to support IssuerSigned CBOR structure [iOS] ([#53](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/53)) via [@phisakel](https://github.com/phisakel)
- Changelog.md update ([#51](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/51)) via [@phisakel](https://github.com/phisakel)
- Vci offer fix for filtering resolved identifiers ([#50](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/50)) via [@phisakel](https://github.com/phisakel)
- Support mdoc Authentication for OpenId4Vp ([#46](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/46)) via [@phisakel](https://github.com/phisakel)
- OpenID4VCI: Allow partial issuing when some documents fail to issue ([#48](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/48)) via [@phisakel](https://github.com/phisakel)
- Issuing - Support for credential offer ([#45](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/45)) via [@phisakel](https://github.com/phisakel)
- Support OpenID4VCI credential offer (resolution of credential offer, issuing of specific doc types) ([#44](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/44)) via [@phisakel](https://github.com/phisakel)
- Chore: Update dependencies for udi-lib-ios-iso18013-data-transfer to … ([#43](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/43)) via [@phisakel](https://github.com/phisakel)
- Return the QR code to the device engagement in string representation ([#42](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/42)) via [@akarabashov](https://github.com/akarabashov)
- Centralization of sec workflows ([#21](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/21)) via [@christosservosNCIN](https://github.com/christosservosNCIN)
- [fix] sdjwt case fix ([#36](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/36)) via [@dtsiflit](https://github.com/dtsiflit)
- Update openid4vci library to v0.0.7 ([#39](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/39)) via [@phisakel](https://github.com/phisakel)
- Update OpenID4VP to v0.0.74 ([#37](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/issues/37)) via [@phisakel](https://github.com/phisakel)
- Update dependencies to latest versions ([#35](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/35)) via [@phisakel](https://github.com/phisakel)
- Update dependencies and refactor StorageManager to support multiple documents with same docType ([#34](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/34)) via [@phisakel](https://github.com/phisakel)
- Update changelog.md ([#32](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/32)) via [@phisakel](https://github.com/phisakel)
- Update dependencies and changelog ([#30](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/30)) via [@phisakel](https://github.com/phisakel)
- Updates due to security helpers changes ([#29](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/29)) via [@phisakel](https://github.com/phisakel)
- Updated Presentation Definition Parsing ([#28](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/28)) via [@phisakel](https://github.com/phisakel)
- Update eudi-lib-ios-siop-openid4vp-swift to version 0.0.72 ([#27](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/27)) via [@phisakel](https://github.com/phisakel)
- Check if iaca variable is nil, refactor to use multiple device private keys ([#23](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/23)) via [@phisakel](https://github.com/phisakel)
- Update README.md ([#25](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/25)) via [@vkanellopoulos](https://github.com/vkanellopoulos)
- Update SECURITY.md ([#22](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/22)) via [@vkanellopoulos](https://github.com/vkanellopoulos)
- Use subjectDistinguishedName for openID4vp verifier, update packages ([#20](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/20)) via [@phisakel](https://github.com/phisakel)
- Fix for verifier name ([#19](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/19)) via [@phisakel](https://github.com/phisakel)
- Reader auth for openid4vp, readme overview ([#18](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/18)) via [@phisakel](https://github.com/phisakel)
- SendResponse takes an onSuccess callback function ([#17](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/17)) via [@phisakel](https://github.com/phisakel)
- Add BlueECC dependency and update eudi-lib-ios-siop-openid4vp-swift version ([#16](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/16)) via [@phisakel](https://github.com/phisakel)
- OpenID4VciRedirectUri public property in wallet kit ([#15](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/15)) via [@phisakel](https://github.com/phisakel)
- Changes for Secure Enclave use ([#14](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/14)) via [@phisakel](https://github.com/phisakel)
- Fixes after updating OpenID4VCI library ([#13](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/13)) via [@phisakel](https://github.com/phisakel)
- Issue documents using OpenID4VCI protocol ([#12](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/12)) via [@phisakel](https://github.com/phisakel)
- Bug fixes for storage manager ([#11](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/11)) via [@phisakel](https://github.com/phisakel)
- Method to begin presentation using any custom PresentationService ([#10](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/10)) via [@phisakel](https://github.com/phisakel)
- Update README and SECURITY.md files ([#9](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/9)) via [@phisakel](https://github.com/phisakel)
- Added delete documents func to wallet kit ([#8](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/8)) via [@phisakel](https://github.com/phisakel)
- Make storage manager methods async throws ([#7](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/7)) via [@phisakel](https://github.com/phisakel)
- Update Package.resolved and add isMandatory property to DocElementsViewModel structure ([#6](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/6)) via [@phisakel](https://github.com/phisakel)
- Develop: limit main actor usage, reader cert variables ([#5](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/5)) via [@phisakel](https://github.com/phisakel)
- Update License and Copyright ([#4](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/4)) via [@phisakel](https://github.com/phisakel)
- Develop ([#3](https://github.com/eu-digital-identity-wallet/eudi-lib-ios-wallet-kit/pull/3)) via [@phisakel](https://github.com/phisakel)
