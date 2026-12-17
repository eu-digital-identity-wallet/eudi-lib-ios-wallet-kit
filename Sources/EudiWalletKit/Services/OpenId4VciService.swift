/*
 * Copyright (c) 2026 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#if openid4vci
import Foundation
import struct os.OSAllocatedUnfairLock
import OpenID4VCI
import JOSESwift
import MdocDataModel18013
import MdocSecurity18013
import Logging
import SensitivityAttribute
import CryptoKit
import Security
import WalletStorage
import SwiftCBOR
import JOSESwift
import SwiftyJSON
import struct OpenID4VCI.ClaimPath
import enum OpenID4VCI.ClaimPathElement
@preconcurrency import LocalAuthentication
import X509
import class eudi_lib_sdjwt_swift.ClaimsVerifier
import class eudi_lib_sdjwt_swift.CompactParser
import class eudi_lib_sdjwt_swift.SDJWTVerifier
import class eudi_lib_sdjwt_swift.SdJwtVcIssuerMetaDataFetcher
import class eudi_lib_sdjwt_swift.SignatureVerifier
import protocol eudi_lib_sdjwt_swift.KeyExpressible
import struct eudi_lib_sdjwt_swift.SignedSDJWT
import JSONWebAlgorithms
import protocol StatiumSwift.NetworkingServiceType

public actor OpenId4VciService {
	let uiCulture: String?
	let logger: Logger
	var config: OpenId4VciConfiguration
	private struct MetadataCache: Sendable {
		var offers = [String: CredentialOffer]()
		var issuers = [String: (CredentialIssuerId, CredentialIssuerMetadata)]()
		var authorizationServers = [String: IdentityAndAccessManagementMetadata]()
	}
	// Static caches are shared across service actors. Keep all access under the same lock.
	private static let metadataCache = OSAllocatedUnfairLock(initialState: MetadataCache())
	var networking: Networking
	var localAuthenticationContext: ThreadSafeAuthContext
	var storage: StorageManager
	var storageService: any DataStorageService
	var transactionLogger: (any TransactionLogger)?
	private var issuanceLogs = [String: TransactionEntry]()
	/// Trust configuration used to validate issuer (document-signer) certificate chains of issued documents.
	var trustConfig: TrustConfiguration
	/// Networking for the WRPRC status list request. Nil uses Statium's `NetworkingService()`.
	let statusNetworking: (any NetworkingServiceType)?
	/// Warnings produced by the WRP registration certificate policy during the last `getIssuer(offer:)` call.
	/// Keyed by credential configuration identifier; the empty key holds request-wide warnings.
	/// `nil` when registration certificate validation is not enabled.
	public private(set) var wrpIssuerWarnings: [String: [RegistrationPolicyViolation]]?
	/// The WRP registration policy decoded from the WRPRC during the last `getIssuer(offer:)` call, if any.
	public private(set) var wrpIssuerPolicy: WrpRegistrationPolicy?
	/// Whether the last `authorizeOffer` call used the stored authorization it was given, refreshed if needed, instead of a new one.
	private(set) var usedStoredAuthorization = false
	typealias FuncKeyAttestationJWT = @Sendable (_ nonce: String?) async throws -> KeyAttestationJWT

	static func validateConfiguration(_ config: OpenId4VciConfiguration) throws {
		guard config.credentialIssuerURL != nil else { throw WalletError(description: "credentialIssuerURL must be set in OpenId4VciConfiguration", code: .internalError) }
	}

	init(uiCulture: String?, config: OpenId4VciConfiguration, networking: Networking, storage: StorageManager, storageService: any DataStorageService, trustConfig: TrustConfiguration, statusNetworking: (any NetworkingServiceType)? = nil, transactionLogger: (any TransactionLogger)? = nil, localAuthenticationContext: ThreadSafeAuthContext) throws {
		try Self.validateConfiguration(config)
		logger = Logger(label: "OpenId4VCI")
		self.uiCulture = uiCulture
		self.networking = networking
		self.localAuthenticationContext = localAuthenticationContext
		self.storage = storage
		self.storageService = storageService
		self.config = config
		self.trustConfig = trustConfig
		self.statusNetworking = statusNetworking
		self.transactionLogger = transactionLogger
	}

	/// Prepare issuing by creating an issue request (id, private key) and an OpenId4VCI service instance
	/// - Parameters:
	///   - docType: document type
	///   - promptMessage: Prompt message for biometric authentication (optional)
	/// - Returns: (Issue request key pair, vci service, unique id)
	func prepareIssuing(id: String, docTypeIdentifier: DocTypeIdentifier, displayName: String?, credentialOptions: CredentialOptions, keyOptions: KeyOptions?, disablePrompt: Bool, promptMessage: String?, offer: CredentialOffer? = nil) async throws -> IssueRequest {
		let usedCredentialOptions = try await validateCredentialOptions(docTypeIdentifier: docTypeIdentifier, credentialOptions: credentialOptions, offer: offer)
		let resolvedDocTypeName = displayName ?? docTypeIdentifier.docTypeOrVct ?? docTypeIdentifier.value
		let localizedDocTypeName = NSLocalizedString(resolvedDocTypeName, comment: "")
		let defaultLocalizedReason = NSLocalizedString("issue_document", comment: "")
		let localizedReason = promptMessage ?? defaultLocalizedReason.replacingOccurrences(of: "{docType}", with: localizedDocTypeName)
		let issueReq = try await EudiWallet.authorizedAction(action: {
			return try beginIssueDocument(id: id, credentialOptions: usedCredentialOptions, keyOptions: keyOptions)
		}, disabled: !config.userAuthenticationRequired || disablePrompt, dismiss: {}, localizedReason: localizedReason, authenticationContext: localAuthenticationContext)
		guard let issueReq else {
			logger.error("User cancelled authentication")
			throw LAError(.userCancel)
		}
		return issueReq
	}

	// create batch keys and return the binding keys and the `CoseKey` public keys in cbor format
	func initSecurityKeys(_ configuration: CredentialConfiguration, clientId: String, issueReq: inout IssueRequest) async throws -> ([BindingKey], [Data]) {
		let algSupported = Set(configuration.credentialSigningAlgValuesSupported)
		// Convert credential issuer supported algorithms to JWSAlgorithm types
		let algTypes = algSupported.compactMap { JWSAlgorithm.AlgorithmType(rawValue: $0) }
		guard !algTypes.isEmpty else {
			throw WalletError(description: "No valid signing algorithms found in credential metadata: \(algSupported)", code: .unsupportedAlgorithm)
		}
		// Find a compatible signing algorithm that both the secure area and credential issuer support
		let permitsPlainJwtFallback = config.allowPlainJwtProof && configuration.supportsPlainJwtProof
			&& !configuration.supportsJwtProofTypeWithAttestation
		let jwtAlgorithms = Set(configuration.jwtProofSigningAlgValuesSupported ?? [])
		let secureAreaAlgorithms = type(of: issueReq.secureArea).supportedEcCurves.compactMap { Self.mapToJWSAlgorithmType($0.defaultSigningAlgorithm) }
		let sharedTypes = algTypes.filter { jwtAlgorithms.contains($0.rawValue) && secureAreaAlgorithms.contains($0) }

		// Prefer a shared algorithm so a retry can reuse the attested keys.
		let sharedAlgorithm = permitsPlainJwtFallback ? try? findCompatibleSigningAlgorithm(algSupported: sharedTypes, keyOptions: &issueReq.keyOptions) : nil
		let selectedAlgorithm = try sharedAlgorithm ?? findCompatibleSigningAlgorithm(algSupported: algTypes, keyOptions: &issueReq.keyOptions)
		guard let algType = Self.mapToJWSAlgorithmType(selectedAlgorithm) else {
			throw WalletError(description: "Unsupported secure area signing algorithm: \(selectedAlgorithm)", code: .unsupportedAlgorithm)
		}
		let publicCoseKeys = try await issueReq.createKeyBatch()
		let publicKeys = try Self.makePublicJwks(from: publicCoseKeys, algorithm: algType)
		let unlockData = try await issueReq.secureArea.unlockKey(id: issueReq.id)
		let signingKeys: [SigningKeyProxy]
		if config.keyAttestationsConfig?.walletAttestationsProvider.requiresKeyProofs == true {
			signingKeys = try makeKeyProofSigners(publicKeys, request: issueReq, algorithm: selectedAlgorithm, unlockData: unlockData)
		} else {
			signingKeys = []
		}
		let canFallbackToPlainJwt = permitsPlainJwtFallback && jwtAlgorithms.contains(algType.rawValue)
		let fallbackKeys = try canFallbackToPlainJwt ? publicKeys.enumerated().map {
			try createBindingKey($0.element, secureAreaSigningAlg: selectedAlgorithm, unlockData: unlockData, index: $0.offset, funcKeyAttestationJWT: nil, clientId: clientId, issueReq: issueReq)
		} : []
		let funcKeyAttestationJWT: FuncKeyAttestationJWT = { nonce in
			do {
				return try await self.getKeyAttestationJWT(publicKeys, signingKeys: signingKeys, nonce: nonce)
			} catch {
				try Task.checkCancellation()
				let isAuthenticationCancellation = (error as? LAError).map {

					[LAError.Code.userCancel, .appCancel, .systemCancel].contains($0.code)

				} ?? false

				guard !(error is CancellationError), (error as? URLError)?.code != .cancelled,
					!isAuthenticationCancellation, !fallbackKeys.isEmpty else { throw error }

				// Only this callback can signal a retry: no credential request has been sent yet.
				throw PlainJwtProofFallback(bindingKeys: fallbackKeys)
			}
		}
		let bindingKey: BindingKey
		if config.keyAttestationsConfig != nil, configuration.supportsAttestationProofType {
			// Send a single `attestation` proof for the whole batch. The key attestation JWT already attests every key
			bindingKey = .attestation(keyAttestationJWT: funcKeyAttestationJWT)
		} else if config.keyAttestationsConfig != nil, configuration.supportsJwtProofTypeWithAttestation, let pk = publicKeys.first {
			bindingKey = try createBindingKey(pk, secureAreaSigningAlg: selectedAlgorithm, unlockData: unlockData, index: 0, funcKeyAttestationJWT: funcKeyAttestationJWT, clientId: clientId, issueReq: issueReq)
		} else if config.allowPlainJwtProof, !configuration.supportsJwtProofTypeWithAttestation {
			let bindingKeys = try publicKeys.enumerated().map {
				try createBindingKey($0.element, secureAreaSigningAlg: selectedAlgorithm, unlockData: unlockData, index: $0.offset, funcKeyAttestationJWT: nil, clientId: clientId, issueReq: issueReq)
			}
			return (bindingKeys, publicCoseKeys.map { Data($0.toCBOR(options: CBOROptions()).encode()) })
		} else {
			throw WalletError(description: "Unsupported credential configuration", code: .unsupportedCredentialConfiguration)
		}
		return ([bindingKey], publicCoseKeys.map { Data($0.toCBOR(options: CBOROptions()).encode()) })
	}

	func createKeyBatchWithAttestation(id: String, credentialOptions: CredentialOptions, keyOptions: KeyOptions?, nonce: String?) async throws -> BatchCreateKeyResult {
		guard let attestationProvider = config.keyAttestationsConfig?.walletAttestationsProvider else {
			throw WalletError(description: "Key attestation configuration is required to create key attestations", code: .unsupportedCredentialConfiguration)
		}
		let request = try IssueRequest(id: id, credentialOptions: credentialOptions, keyOptions: keyOptions)
		let publicCoseKeys = try await request.createKeyBatch()
		let publicKeys = try Self.makePublicJwks(from: publicCoseKeys)
		let signingKeys: [SigningKeyProxy]
		if attestationProvider.requiresKeyProofs {
			guard let firstKey = publicKeys.first else {
				throw WalletError(description: "Key attestation requires at least one credential key", code: .internalError)
			}
			let algorithm = await request.secureArea.defaultSigningAlgorithm(ecCurve: firstKey.crv.coseEcCurve)
			let unlockData = try await request.secureArea.unlockKey(id: request.id)
			signingKeys = try makeKeyProofSigners(publicKeys, request: request, algorithm: algorithm, unlockData: unlockData)
		} else {
			signingKeys = []
		}
		let keyAttestation = try await attestationProvider.getKeysAttestation(keys: publicKeys, signingKeys: signingKeys, nonce: nonce)
		return BatchCreateKeyResult(keys: publicCoseKeys, keyAttestation: keyAttestation)
	}

	private static func makePublicJwks(from publicCoseKeys: [CoseKey], algorithm: JWSAlgorithm.AlgorithmType? = nil) throws -> [ECPublicKey] {
		try publicCoseKeys.map {
			var additionalParameters: [String: String] = ["use": "sig", "kid": UUID().uuidString]
			if let algorithm { additionalParameters["alg"] = JWSAlgorithm(algorithm).name }
			return try ECPublicKey(publicKey: try $0.toSecKey(), additionalParameters: additionalParameters)
		}
	}

	func getKeyAttestationJWT(_ publicKeys: [ECPublicKey], signingKeys: [SigningKeyProxy] = [], nonce: String?) async throws -> KeyAttestationJWT {
		guard let attestationProvider = config.keyAttestationsConfig?.walletAttestationsProvider else {
			throw WalletError(description: "Key attestation configuration is required to create key attestations", code: .unsupportedCredentialConfiguration)
		}
		let jwt = try await attestationProvider.getKeysAttestation(keys: publicKeys, signingKeys: signingKeys, nonce: nonce)
		let keyAttestationJwt: KeyAttestationJWT = try .init(jws: .init(compactSerialization: jwt))
		return keyAttestationJwt
	}

	private func makeKeyProofSigners(_ publicKeys: [ECPublicKey], request: IssueRequest,
		algorithm: MdocDataModel18013.SigningAlgorithm, unlockData: Data?) throws -> [SigningKeyProxy] {
		try publicKeys.enumerated().map { index, publicKey in
			.custom(try SecureAreaSigner(secureArea: request.secureArea, id: request.id, index: index,
				publicKey: publicKey, curve: publicKey.crv.coseEcCurve, ecAlgorithm: algorithm,
				unlockData: unlockData, context: localAuthenticationContext))
		}
	}

	func setConfiguration(_ config: OpenId4VciConfiguration) {
		self.config = config
	}

	func setLocalAuthenticationContext(localAuthenticationContext: ThreadSafeAuthContext = ThreadSafeAuthContext()) {
		self.localAuthenticationContext = localAuthenticationContext
	}

	private func createBindingKey(_ publicKeyJWK: ECPublicKey, secureAreaSigningAlg: MdocDataModel18013.SigningAlgorithm, unlockData: Data?, index: Int, funcKeyAttestationJWT: FuncKeyAttestationJWT?, clientId: String, issueReq: IssueRequest) throws -> BindingKey {
		let algType = Self.mapToJWSAlgorithmType(secureAreaSigningAlg)!
		let signer = try SecureAreaSigner(secureArea: issueReq.secureArea, id: issueReq.id, index: index, publicKey: publicKeyJWK, curve: publicKeyJWK.crv.coseEcCurve, ecAlgorithm: secureAreaSigningAlg, unlockData: unlockData, context: localAuthenticationContext)
		let bindingKey: BindingKey
		if let funcKeyAttestationJWT {
			bindingKey = try .jwtKeyAttestation(algorithm: JWSAlgorithm(algType), keyAttestationJWT: funcKeyAttestationJWT, keyIndex: UInt(index), privateKey: .custom(signer), issuer: clientId)
		} else {
			bindingKey = .jwt(algorithm: JWSAlgorithm(algType), jwk: publicKeyJWK, privateKey: .custom(signer), issuer: clientId)
		}
		return bindingKey
	}

	static func credentialOffer(for key: String) -> CredentialOffer? {
		metadataCache.withLock { $0.offers[key] }
	}

	static func cacheCredentialOffer(_ offer: CredentialOffer, for key: String) {
		metadataCache.withLock { $0.offers[key] = offer }
	}

	/// Clear the issuer and authorization server metadata caches
	static func clearIssuerAndAuthorizationMetadataCache() {
		Self.metadataCache.withLock {
			$0.issuers.removeAll()
			$0.authorizationServers.removeAll()
		}
	}

	public nonisolated func beginIssueDocument(id: String, credentialOptions: CredentialOptions, keyOptions: KeyOptions?, bDeferred: Bool = false) throws -> IssueRequest {
		let ir = try IssueRequest(id: id, credentialOptions: credentialOptions, keyOptions: keyOptions)
		return ir
	}

	/// End issuing by saving the issuing document (and its private key) in storage
	/// - Parameter issued: The issued document
	public func endIssueDocument(_ issued: WalletStorage.Document, batch: [WalletStorage.Document]?) async throws {
		try await storageService.saveDocument(issued, batch: batch, allowOverwrite: true)
	}

	public func resolveOfferUrlDocTypes(offerUri: String) async throws -> OfferedIssuanceModel {
		let fetcher = Fetcher<CredentialOfferRequestObject>(session: networking)
		let metadataResolver = Self.makeMetadataResolver(networking)
		let oidcFetcher = Fetcher<OIDCProviderMetadata>(session: networking)
		let oauthFetcher = Fetcher<AuthorizationServerMetadata>(session: networking)
		let authorizationResolver = AuthorizationServerMetadataResolver(oidcFetcher: oidcFetcher, oauthFetcher: oauthFetcher)
		let resolver = CredentialOfferRequestResolver(fetcher: fetcher, credentialIssuerMetadataResolver: metadataResolver, authorizationServerMetadataResolver: authorizationResolver)
		let result = await resolver.resolve(source: try CredentialOfferRequest(urlString: offerUri), policy: config.issuerMetadataPolicy)
		switch result {
		case .success(let offer):
			return try await resolveOfferDocTypes(offerUri: offerUri, offer: offer)
		case .failure(let error):
			let recoverySource = try CredentialOfferRequest(urlString: offerUri)
			let recoveredError = await recoverySource.recoverMetadataError(
				from: error, policy: config.issuerMetadataPolicy, fetcher: fetcher, metadataResolver: metadataResolver)
			throw WalletError(description: "Unable to resolve credential offer: \(CredentialOfferRequest.metadataErrorDescription(for: recoveredError))", code: .offerResolutionFailed, innerError: recoveredError)
		}
	}

	/// Resolve issue offer and return available document metadata
	/// - Parameters:
	///   - uriOffer: Uri of the offer (from a QR or a deep link)
	///   - format: format of the exchanged data
	/// - Returns: The data of the document
	public func resolveOfferDocTypes(offerUri: String, offer: CredentialOffer) async throws -> OfferedIssuanceModel {
		let code: Grants.PreAuthorizedCode? = switch offer.grants {	case .preAuthorizedCode(let preAuthorizedCode): preAuthorizedCode; case .both(_, let preAuthorizedCode): preAuthorizedCode; case .authorizationCode(_), .none: nil	}
		Self.cacheCredentialOffer(offer, for: offerUri)
		if let authorizationServer = offer.authorizationServerMetadata.issuerURL {
			Self.metadataCache.withLock { $0.authorizationServers[authorizationServer.absoluteString] = offer.authorizationServerMetadata }
		}
		let credentialInfo = try getCredentialOfferedModels(credentialsSupported: offer.credentialIssuerMetadata.credentialsSupported.filter { offer.credentialConfigurationIdentifiers.contains($0.key) }, batchCredentialIssuance: offer.credentialIssuerMetadata.batchCredentialIssuance)
		let issuerName = offer.credentialIssuerMetadata.display.map(\.displayMetadata).getName(uiCulture) ?? offer.credentialIssuerIdentifier.url.host ?? offer.credentialIssuerIdentifier.url.absoluteString
		let issuerLogoUrl = offer.credentialIssuerMetadata.display.map(\.displayMetadata).getLogo(uiCulture)?.uri?.absoluteString
		// authorize registration certificate policy if enabled in the wallet configuration
		let warnings: [String: [RegistrationPolicyViolation]]?
		let registrationPolicy: WrpRegistrationPolicy?
		if let enforcement = makeRegistrationCertificatePolicy() {
			let authorizer = IssuanceAuthorizer(policy: enforcement.policy)
			_ = try? await authorizer.authorize(credentialOffer: offer)
			warnings = await enforcement.validator.wrpVciWarnings
			registrationPolicy = await enforcement.validator.wrpVciRegistrationPolicy
		} else {
			warnings = nil
			registrationPolicy = nil
		}
		return OfferedIssuanceModel(issuerName: issuerName, issuerLogoUrl: issuerLogoUrl, docModels: credentialInfo.map(\.offered), grants: offer.grants, txCodeSpec: code?.txCode, wrpVciRegistrationPolicy: registrationPolicy, wrpVciWarnings: warnings, issuerMetadata: offer.credentialIssuerMetadata)
	}

	/// Resolve the issuer's WRP registration certificate for a set of credential configuration identifiers
	/// without starting an issuance flow.
	///
	/// Builds a synthetic credential offer from the issuer metadata, validates the WRPRC against
	/// the trust configuration, and checks each requested configuration against the issuer's
	/// `provides_attestations` claim.
	/// - Parameter credentialConfigurationIds: The credential configuration identifiers to check.
	/// - Returns: An ``IssuerResponse`` with an empty documents array, containing the decoded
	///   registration policy and any violations.
	public func resolveIssuerRegistration(credentialConfigurationIds: [String]) async throws -> IssuerResponse {
		let docTypeIdentifiers = credentialConfigurationIds.map { DocTypeIdentifier.identifier($0) }
		let (_, offer) = try await buildCredentialOffer(for: docTypeIdentifiers)
		let warnings: [String: [RegistrationPolicyViolation]]?
		let registrationPolicy: WrpRegistrationPolicy?
		if let enforcement = makeRegistrationCertificatePolicy() {
			let authorizer = IssuanceAuthorizer(policy: enforcement.policy)
			_ = try? await authorizer.authorize(credentialOffer: offer)
			warnings = await enforcement.validator.wrpVciWarnings
			registrationPolicy = await enforcement.validator.wrpVciRegistrationPolicy
		} else {
			warnings = nil
			registrationPolicy = nil
		}
		return IssuerResponse(documents: [], wrpIssuerWarnings: warnings, wrpIssuerPolicy: registrationPolicy)
	}

	func resolveCredentialOptions(batchCredentialIssuance: BatchCredentialIssuance?, credentialReusePolicy: CredentialReusePolicy? = nil, userCredentialOptions: CredentialOptions? = nil) throws -> CredentialOptions {
		let selectedPolicy = try CredentialReusePolicyValidator.selectMatchingPolicy(
			issuerPolicy: credentialReusePolicy,
			walletSupported: OpenId4VciConfiguration.supportedCredentialReusePolicies
		)
		var issuerSpecifiedBatchSize = CredentialReusePolicyValidator.determineBatchSize(
			selectedPolicy: selectedPolicy,
			issuerBatchSize: batchCredentialIssuance?.batchSize
		) ?? 1
		// Limited-time dictates that a single instance of the attestation is issued that can be used for a limited period.
		if let selectedPolicy, selectedPolicy.method == .limitedTime { issuerSpecifiedBatchSize = 1 }
		let reissueTriggerUnused: Int?
		let reissueTriggerLifetimeLeft: Int?
		switch selectedPolicy {
		case .onceOnly(_, let triggerUnused):
			reissueTriggerUnused = triggerUnused
			reissueTriggerLifetimeLeft = nil
		case .limitedTime(let triggerLifetimeLeft):
			reissueTriggerUnused = nil
			reissueTriggerLifetimeLeft = triggerLifetimeLeft
		case .rotatingBatch(_, let triggerLifetimeLeft):
			reissueTriggerUnused = nil
			reissueTriggerLifetimeLeft = triggerLifetimeLeft
		case .perRelyingParty(_, let triggerUnused, let triggerLifetimeLeft):
			reissueTriggerUnused = triggerUnused
			reissueTriggerLifetimeLeft = triggerLifetimeLeft
		case nil:
			reissueTriggerUnused = nil
			reissueTriggerLifetimeLeft = nil
		}
		let resolvedPolicy: CredentialPolicy = if case .onceOnly = selectedPolicy { .oneTimeUse } else { .rotateUse }
		var resolved = userCredentialOptions ?? CredentialOptions(
			credentialPolicy: resolvedPolicy,
			batchSize: issuerSpecifiedBatchSize,
			reissueTriggerUnused: reissueTriggerUnused,
			reissueTriggerLifetimeLeft: reissueTriggerLifetimeLeft
		)
		if resolved.batchSize > issuerSpecifiedBatchSize {
			logger.warning("Credential options batch size \(resolved.batchSize) is larger than the default batch size \(issuerSpecifiedBatchSize). Using the default batch size.")
			resolved.batchSize = issuerSpecifiedBatchSize
		}
		if credentialReusePolicy != nil {
			// Issuer-defined reuse policy takes precedence over user-provided policy fields.
			resolved.credentialPolicy = resolvedPolicy
			resolved.batchSize = issuerSpecifiedBatchSize
			resolved.reissueTriggerUnused = reissueTriggerUnused
			resolved.reissueTriggerLifetimeLeft = reissueTriggerLifetimeLeft
		}
		return resolved
	}

	func getIssuerReusePolicy(_ docTypeIdentifier: DocTypeIdentifier, credentialsSupported: [CredentialConfigurationIdentifier: CredentialSupported]) -> CredentialReusePolicy? {
		let matchingCredential = credentialsSupported.first {
			switch $0.value {
			case .msoMdoc(let msoMdoc):
				return if let identifier = docTypeIdentifier.configurationIdentifier { $0.key.value == identifier }
				else if let docType = docTypeIdentifier.docType { msoMdoc.docType == docType }
				else { false }
			case .sdJwtVc(let sdJwtVc):
				return if let identifier = docTypeIdentifier.configurationIdentifier { $0.key.value == identifier }
				else if let vct = docTypeIdentifier.vct { sdJwtVc.vct == vct }
				else { false }
			default:
				return false
			}
		}?.value
		return switch matchingCredential {
		case .msoMdoc(let msoMdoc): msoMdoc.credentialMetadata?.credentialReusePolicy
		case .sdJwtVc(let sdJwtVc): sdJwtVc.credentialMetadata?.credentialReusePolicy
		default: nil
		}
	}

	func getMetadataDefaultCredentialOptions(_ docTypeIdentifier: DocTypeIdentifier, offerMetadata: CredentialIssuerMetadata? = nil, userCredentialOptions: CredentialOptions? = nil) async throws -> CredentialOptions {
		let metaData: CredentialIssuerMetadata = if let offerMetadata { offerMetadata } else { try await getIssuerMetadata() }
		let issuerReusePolicy = getIssuerReusePolicy(docTypeIdentifier, credentialsSupported: metaData.credentialsSupported)
		return try resolveCredentialOptions(batchCredentialIssuance: metaData.batchCredentialIssuance, credentialReusePolicy: issuerReusePolicy, userCredentialOptions: userCredentialOptions)
	}

	func getIssuer(offer: CredentialOffer) async throws -> Issuer {
		var dpopConstructor: DPoPConstructorType? = nil
		let credentialIssuerId = offer.credentialIssuerIdentifier.url.absoluteString
		if config.requireDpop {
			let key = config.dpopKey(credentialIssuerId: credentialIssuerId, clientAttestationAlgorithms: offer.authorizationServerMetadata.clientAttestationPopSigningAlgValuesSupported)
			dpopConstructor = try await config.makePoPConstructor(popUsage: .dpop, privateKeyId: key.id, algorithms: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported, keyOptions: key.keyOptions, context: localAuthenticationContext)
		}
		let registrationCertificateEnforcement = makeRegistrationCertificatePolicy()
		let vciConfig = try await config.toOpenId4VCIConfig(credentialIssuerId: credentialIssuerId, clientAttestationPopSigningAlgValuesSupported: offer.authorizationServerMetadata.clientAttestationPopSigningAlgValuesSupported, registrationCertificatePolicy: registrationCertificateEnforcement?.policy, context: localAuthenticationContext)
		if let (_, validator) = registrationCertificateEnforcement {
			let result = try await Issuer.make(credentialOffer: offer, config: vciConfig, dpopConstructor: dpopConstructor, session: networking)
			let typedWarnings = await validator.wrpVciWarnings
			wrpIssuerWarnings = typedWarnings
			wrpIssuerPolicy = await validator.wrpVciRegistrationPolicy
			if !result.warnings.isEmpty {
				logger.warning("WRP registration certificate warnings", metadata: wrpWarningMetadata(
					typedWarnings, code: { $0.reason.logCode }, details: String(describing: result.warnings.mapValues { $0.map(\.value) })
				))
			}
			return result.issuer
		}
		return try Issuer(authorizationServerMetadata: offer.authorizationServerMetadata, issuerMetadata: offer.credentialIssuerMetadata, config: vciConfig, parPoster: Poster(session: networking), tokenPoster: Poster(session: networking), requesterPoster: Poster(session: networking), deferredRequesterPoster: Poster(session: networking), notificationPoster: Poster(session: networking), challengePoster: Poster(session: networking), noncePoster: Poster(session: networking), dpopConstructor: dpopConstructor)
	}

	/// Builds the WRPRC enforcement policy for `OpenId4VCIConfig.registrationCertificatePolicy`
	/// when enabled in the wallet configuration; the WRPRC is validated by ``WrpVciRegistrationValidator``
	/// using the wallet trust configuration. The validator is returned alongside the policy so the
	/// decoded registration policy can be read after enforcement.
	func makeRegistrationCertificatePolicy() -> (policy: RegistrationCertificatePolicy, validator: WrpVciRegistrationValidator)? {
		guard config.validateRegistrationCertificate else { return nil }
		let validator = WrpVciRegistrationValidator(trustConfig: trustConfig, statusNetworking: statusNetworking)
		let policy = RegistrationCertificatePolicy { wrpac, wrprc, offeredConfigurations in
			await validator.validateCertificate(wrpac: wrpac, wrprc: wrprc, offeredConfigurations: offeredConfigurations)
		}
		return (policy, validator)
	}

	public func getIssuerMetadata() async throws -> CredentialIssuerMetadata {
		let (_, metadata) = try await resolveIssuerMetadata()
		return metadata
	}

	func dpopKeyId(configuration: CredentialConfiguration) -> String? {
		guard config.requireDpop else { return nil }
		return config.dpopKey(credentialIssuerId: configuration.credentialIssuerIdentifier, clientAttestationAlgorithms: configuration.clientAttestationPopSigningAlgValuesSupported?.map { JWSAlgorithm(name: $0) }).id
	}

	func getIssuerForDeferred(data: DeferredIssuanceModel, configuration: CredentialConfiguration) async throws -> Issuer {
		let vciConfig = try await config.toOpenId4VCIConfig(credentialIssuerId: configuration.credentialIssuerIdentifier, clientAttestationPopSigningAlgValuesSupported: configuration.clientAttestationPopSigningAlgValuesSupported?.map { JWSAlgorithm(name: $0) }, context: localAuthenticationContext)
		var dpopConstructor: DPoPConstructor? = nil
		let dpopSigningAlgValuesSupported = configuration.dpopSigningAlgValuesSupported?.map { JWSAlgorithm(name: $0) }
		if config.requireDpop {
			let key = config.deferredDpopKey(storedKeyId: data.dpopKeyId, credentialIssuerId: configuration.credentialIssuerIdentifier)
			dpopConstructor = try await config.makePoPConstructor(popUsage: .dpop, privateKeyId: key.id, algorithms: dpopSigningAlgValuesSupported, keyOptions: key.keyOptions, context: localAuthenticationContext)
		}
		let (_, issuerMetadata) = try await resolveIssuerMetadata()
		guard let authorizationServer = issuerMetadata.authorizationServers?.first else {
			throw WalletError(description: "Invalid authorization server - no authorization server found", code: .authorizationFailed)
		}
		let authorizationServerMetadata = try await Self.resolveAuthorizationServerMetadata(url: authorizationServer, networking: networking)
		return try Issuer(authorizationServerMetadata: authorizationServerMetadata, issuerMetadata: issuerMetadata, config: vciConfig, dpopConstructor: dpopConstructor, session: networking)
	}

	func authorizeOffer(offerUri: String, docTypeModels: [OfferedDocModel], txCodeValue: String?, authorized: AuthorizedRequest?, forceRefreshToken: Bool, backgroundOnly: Bool = false,  additionalAuthorizationParameters: [String: String]) async throws -> (AuthorizeRequestOutcome, Issuer, [CredentialConfiguration], [String: [RegistrationPolicyViolation]]?) {
		guard let offer = Self.credentialOffer(for: offerUri) else {
			throw WalletError(description: "offerUri \(offerUri) not resolved. resolveOfferDocTypes must be called first", code: .internalError)
		}
		let credentialConfigurations = docTypeModels.compactMap { try? getCredentialConfiguration(credentialIssuerIdentifier: offer.credentialIssuerIdentifier.url.absoluteString, issuerDisplay: offer.credentialIssuerMetadata.display, credentialsSupported: offer.credentialIssuerMetadata.credentialsSupported, identifier: $0.credentialConfigurationIdentifier, docType: $0.docType, vct: $0.vct, batchCredentialIssuance: offer.credentialIssuerMetadata.batchCredentialIssuance, dpopSigningAlgValuesSupported: offer.authorizationServerMetadata.dpopSigningAlgValuesSupported?.map(\.name), clientAttestationPopSigningAlgValuesSupported: offer.authorizationServerMetadata.clientAttestationPopSigningAlgValuesSupported?.map(\.name)) }
		guard credentialConfigurations.count > 0, credentialConfigurations.count == docTypeModels.count else {
			throw WalletError(description: "Missing Credential identifiers - expected: \(docTypeModels.count), found: \(credentialConfigurations.count)", code: .internalError)
		}
		let code: Grants.PreAuthorizedCode? = switch offer.grants {	case .preAuthorizedCode(let preAuthorizedCode): preAuthorizedCode; case .both(_, let preAuthorizedCode): preAuthorizedCode; case .authorizationCode(_), .none: nil	}
		let txCodeSpec: TxCode? = code?.txCode
		let preAuthorizedCode: String? = code?.preAuthorizedCode
		let issuer = try await getIssuer(offer: offer)
		if preAuthorizedCode != nil && txCodeSpec != nil && txCodeValue == nil {
			throw WalletError(description: "A transaction code is required for this offer", code: .authorizationFailed)
		}
		let authorizedOutcome: AuthorizeRequestOutcome
		usedStoredAuthorization = false
		if var authorized {
			do {
				logger.info("Checked access token validity", metadata: [
					"issued.at": "\(Date(timeIntervalSinceReferenceDate: authorized.timeStamp), sensitivity: .sensitive)",
					"expires.at": "\(Date(timeIntervalSinceReferenceDate: authorized.timeStamp + (authorized.accessToken.expiresIn ?? 0)), sensitivity: .sensitive)"
				])
				authorized = try await refreshAuthorization(issuer: issuer, authorized: authorized,	configuration: credentialConfigurations[0], forceRefreshToken: forceRefreshToken)
				authorizedOutcome = .authorized(authorized)
				usedStoredAuthorization = true
				return (authorizedOutcome, issuer, credentialConfigurations, wrpIssuerWarnings)
			}
			catch CredentialIssuanceError.requestFailed(let code, let error, let description) where !backgroundOnly && forceRefreshToken && (400..<500).contains(code) {
				logger.error("Refresh token authentication failure with status code \(code)", metadata: [
					"error": "\(String(describing: error), sensitivity: .sensitive)",
					"description": "\(description ?? "", sensitivity: .sensitive)"
				])
			}
		}
		if let preAuthorizedCode, let authCode = try? IssuanceAuthorization(preAuthorizationCode: preAuthorizedCode, txCode: txCodeSpec) {
			let vciConfig = try await config.toOpenId4VCIConfig(credentialIssuerId: offer.credentialIssuerIdentifier.url.absoluteString, clientAttestationPopSigningAlgValuesSupported: offer.authorizationServerMetadata.clientAttestationPopSigningAlgValuesSupported, context: localAuthenticationContext)
			let authorized = try await issuer.authorizeWithPreAuthorizationCode(credentialOffer: offer, authorizationCode: authCode, client: vciConfig.client, transactionCode: txCodeValue)
			authorizedOutcome = .authorized(authorized)
		} else if !backgroundOnly {
			authorizedOutcome = try await authorizeRequestWithAuthCodeUseCase(
				issuer: issuer,
				offer: offer,
				additionalAuthorizationParameters: additionalAuthorizationParameters
			)
		} else {
			throw WalletError(description: "Offer requires user interaction for authorization, but backgroundOnly is set to true, forced refresh token is \(forceRefreshToken).", code: .authorizationFailed)
		}
		return (authorizedOutcome, issuer, credentialConfigurations, wrpIssuerWarnings)
	}

	func issueDocumentByOfferUrl(issuer: Issuer, offer: CredentialOffer, authorizedOutcome: AuthorizeRequestOutcome, configuration: CredentialConfiguration, bindingKeys: [BindingKey], publicKeys: [Data], promptMessage: String? = nil) async throws -> IssuanceOutcome {
		if case .presentation_request(let url, let authRequested) = authorizedOutcome {
			logger.info("Received dynamic issuance request", metadata: ["request.url": "\(String(describing: url), sensitivity: .sensitive)"])
			let uuid = UUID().uuidString
			Self.cacheCredentialOffer(offer, for: uuid)
			return .pending(PendingIssuanceModel(pendingReason: .presentation_request_url(url.absoluteString), configuration: configuration, metadataKey: uuid, pckeCodeVerifier: authRequested.pkceVerifier.codeVerifier, pckeCodeVerifierMethod: authRequested.pkceVerifier.codeVerifierMethod, state: authRequested.state ))
		}
		guard case .authorized(let authorized) = authorizedOutcome else {
			throw WalletError(description: "Invalid authorized request outcome", code: .authorizationFailed)
		}
		let id = configuration.configurationIdentifier.value; let sc = configuration.scope; let dn = configuration.display.getName(uiCulture) ?? ""
		logger.info("Starting credential issuance", metadata: [
			"credential.id": "\(String(describing: id), sensitivity: .sensitive)",
			"credential.scope": "\(sc ?? "", sensitivity: .sensitive)",
			"credential.displayName": "\(String(describing: dn), sensitivity: .sensitive)"
		])
		let res = try await Self.submissionUseCase(authorized, issuer: issuer, configuration: configuration, bindingKeys: bindingKeys, publicKeys: publicKeys, dpopKeyId: dpopKeyId(configuration: configuration), logger: logger)
		return res
	}

	static func makeMetadataResolver(_ networking: any Networking) -> CredentialIssuerMetadataResolver {
	 CredentialIssuerMetadataResolver(fetcher: MetadataFetcher(rawFetcher: RawDataFetcher(session: networking), processor: MetadataProcessor()))
	}

	static func resolveAuthorizationServerMetadata(url: URL, networking: any Networking) async throws -> IdentityAndAccessManagementMetadata {
		if let cachedMetadata = Self.metadataCache.withLock({ $0.authorizationServers[url.absoluteString] }) {
			return cachedMetadata
		}
		let resolver = AuthorizationServerMetadataResolver(oidcFetcher: Fetcher<OIDCProviderMetadata>(session: networking), oauthFetcher: Fetcher<AuthorizationServerMetadata>(session: networking))
		let metadata = try await resolver.resolve(url: url).get()
		Self.metadataCache.withLock { $0.authorizationServers[url.absoluteString] = metadata }
		return metadata
	}

	func resolveIssuerMetadata() async throws -> (CredentialIssuerId, CredentialIssuerMetadata) {
		let issuerURL = config.credentialIssuerURL!
		// Check cache first
		if let cachedResult = Self.metadataCache.withLock({ $0.issuers[issuerURL] }) {
			return cachedResult
		}
		let credentialIssuerIdentifier = try CredentialIssuerId(issuerURL)
		let issuerMetadata = try await Self.makeMetadataResolver(networking).resolve(source: .credentialIssuer(credentialIssuerIdentifier), policy: config.issuerMetadataPolicy)
		switch issuerMetadata {
		case .success(let metaData):
			let result = (credentialIssuerIdentifier, metaData)
			Self.metadataCache.withLock { $0.issuers[issuerURL] = result }
			return result
		case .failure(let error):
			let errorDescription = error.localizedDescription
			throw WalletError(description: "Failed to resolve issuer metadata: \(errorDescription)", code: .issuerMetadataResolutionFailed, innerError: error)
		}
	}

	func validateCredentialOptions(docTypeIdentifier: DocTypeIdentifier, credentialOptions: CredentialOptions?, offer: CredentialOffer? = nil) async throws -> CredentialOptions {
		return try await getMetadataDefaultCredentialOptions(docTypeIdentifier, offerMetadata: offer?.credentialIssuerMetadata, userCredentialOptions: credentialOptions)
	}

	/// Reissue a document by loading its metadata from storage and resolving the credential configuration from the issuer
	///
	/// If ``userAuthenticationRequired`` is true, user authentication is required. The authentication prompt message has localisation key "issue_document"
	/// - Parameters:
	///   - documentId: The ID of the document to reissue
	///   - credentialOptions: Credential options specifying batch size and credential policy. If nil, defaults from the configuration are used.
	///   - keyOptions: Key options (secure area name and other options) for the document issuing (optional)
	///   - promptMessage: Prompt message for biometric authentication (optional)
	///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR) (optional)
	/// - Returns: Array of issued documents. They are saved in storage.
	@discardableResult func reissueDocument(documentId: WalletStorage.Document.ID, docMetadata: DocMetadata, authorized: AuthorizedRequest? = nil, credentialOptions: CredentialOptions? = nil, keyOptions: KeyOptions? = nil, promptMessage: String? = nil, backgroundOnly: Bool = false, additionalAuthorizationParameters: [String: String]? = nil) async throws -> [WalletStorage.Document] {
		let (credentialConfigurations, offer) = try await buildCredentialOffer(for: [.identifier(docMetadata.configurationIdentifier)])
		let credentialConfiguration = credentialConfigurations.first!
		// Keep the document when the issuer changed the format or type of its credential config
		if let document = storage.getDocumentModel(id: documentId) {
			let configurationType = credentialConfiguration.format == .cbor ? credentialConfiguration.docType : credentialConfiguration.vct
			guard credentialConfiguration.format == document.docDataFormat, configurationType == document.docType else {
				throw WalletError(description: "Reissuance not possible: credential configuration \(docMetadata.configurationIdentifier) is \(configurationType ?? "") (\(credentialConfiguration.format)), document \(documentId) is \(document.docType) (\(document.docDataFormat))", code: .reissuanceConfigurationMismatch, context: ["documentId": documentId, "configurationIdentifier": docMetadata.configurationIdentifier, "configurationType": configurationType ?? "", "configurationFormat": credentialConfiguration.format.rawValue, "documentType": document.docType, "documentFormat": document.docDataFormat.rawValue])
			}
		}
		let offerUri = UUID().uuidString
		Self.cacheCredentialOffer(offer, for: offerUri)
		let docTypes = [makeOfferedDocModel(from: credentialConfiguration, credentialOptions: credentialOptions, keyOptions: keyOptions)]
		// Background retries for the same stored document update one transaction, and interactive calls create separate transactions.
		let transactionId = backgroundOnly ? "background-reissuance:" + documentId : UUID().uuidString
		let reissueAction: (Bool) async throws -> [WalletStorage.Document] = { forceRefreshToken in
			return try await self.issueDocumentsByOfferUrl(
				offerUri: offerUri,
				docTypes: docTypes,
				authorized: authorized,
				storedAuthorizationLifetime: docMetadata.storedAuthorizationLifetime,
				forceRefreshToken: forceRefreshToken,
				documentId: documentId,
				txCodeValue: nil,
				promptMessage: promptMessage,
				backgroundOnly: backgroundOnly,
				issuanceTransactionIds: [transactionId],
				additionalAuthorizationParameters: additionalAuthorizationParameters
			).documents
		}
		do {
			return try await reissueAction(false)
		} catch CredentialIssuanceError.requestFailed(let code, let error, let description) where (400..<500).contains(code) {
				logger.error("Authentication failure with status code \(code)", metadata: [
					"error": "\(String(describing: error), sensitivity: .sensitive)",
					"description": "\(description ?? "", sensitivity: .sensitive)"
				])
			return try await reissueAction(true)
		}
		catch PostError.requestError(let code, let error) where (400..<500).contains(code) {
				logger.error("Authentication failure with status code \(code)", metadata: ["error": "\(String(describing: error), sensitivity: .sensitive)"])
			return try await reissueAction(true)
		}
	}

	/// Issue multiple documents using OpenId4Vci protocol
	///
	/// If ``userAuthenticationRequired`` is true, user authentication is required. The authentication prompt message has localisation key "issue_document"
	/// - Parameters:
	///   - docTypeIdentifiers: Array of document type identifiers (msoMdoc, sdJwt, or configuration identifier)
	///   - credentialOptions: Credential options specifying batch size and credential policy. If nil, defaults are fetched from issuer metadata.
	///   - keyOptions: Key options (secure area name and other options) for the document issuing (optional)
	///   - promptMessage: Prompt message for biometric authentication (optional)
	///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR) (optional)
	/// - Returns: Array of issued documents. They are saved in storage.
	@available(*, deprecated, message: "Use issueDocuments(configuration:, promptMessage:)")
	@discardableResult public func issueDocuments(docTypeIdentifiers: [DocTypeIdentifier], credentialOptions: CredentialOptions? = nil, keyOptions: KeyOptions? = nil, promptMessage: String? = nil, additionalAuthorizationParameters: [String: String]? = nil) async throws -> [WalletStorage.Document] {

		let configuration: [DocumentIssuanceConfiguration] = docTypeIdentifiers.map {
			.init(docTypeIdentifier: $0, credentialOptions: credentialOptions, keyOptions: keyOptions)
		}

		return try await issueDocuments(
			configuration: configuration,
			promptMessage: promptMessage,
			additionalAuthorizationParameters: additionalAuthorizationParameters
		)
	}


	/// Issue multiple documents using OpenId4Vci protocol
	///
	/// If ``userAuthenticationRequired`` is true, user authentication is required. The authentication prompt message has localisation key "issue_document"
	/// - Parameters:
	///   - configuration: Per issuance document configuration defining ``DocTypeIdentifier``, CredentialOptions and KeyOptions
	///   - promptMessage: Prompt message for biometric authentication (optional)
	///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR) (optional)
	/// - Returns: Array of issued documents. They are saved in storage.
	@discardableResult public func issueDocuments(configuration: [DocumentIssuanceConfiguration], promptMessage: String? = nil, additionalAuthorizationParameters: [String: String]? = nil) async throws -> [WalletStorage.Document] {
		try await issueDocumentsWithResults(
			configuration: configuration,
			promptMessage: promptMessage,
			additionalAuthorizationParameters: additionalAuthorizationParameters
		).documents
	}

	/// Issues documents and reports individual failures alongside stored successes.
	/// Throws the original error when every document fails, or setup/authorization fails.
	@available(*, deprecated, message: "Use issueDocumentsWithResults(configuration:, promptMessage:)")
	public func issueDocumentsWithResults(docTypeIdentifiers: [DocTypeIdentifier], credentialOptions: CredentialOptions? = nil, keyOptions: KeyOptions? = nil, promptMessage: String? = nil, additionalAuthorizationParameters: [String: String]? = nil) async throws -> DocumentIssuanceResult {
		let configuration: [DocumentIssuanceConfiguration] = docTypeIdentifiers.map {
			.init(docTypeIdentifier: $0, credentialOptions: credentialOptions, keyOptions: keyOptions)
		}

		return try await issueDocumentsWithResults(
			configuration: configuration,
			promptMessage: promptMessage,
			additionalAuthorizationParameters: additionalAuthorizationParameters
		)
	}

	/// Issues documents and reports individual failures alongside stored successes.
	/// Throws the original error when every document fails, or setup/authorization fails.
	public func issueDocumentsWithResults(configuration: [DocumentIssuanceConfiguration], promptMessage: String? = nil, additionalAuthorizationParameters: [String: String]? = nil) async throws -> DocumentIssuanceResult {
		if configuration.isEmpty { return DocumentIssuanceResult(documents: [], failures: []) }
		let (credentialConfigurations, offer) = try await buildCredentialOffer(
			for: configuration.map { $0.docTypeIdentifier
			})
		// Cache the offer with a generated UUID
		let offerUri = UUID().uuidString
		Self.cacheCredentialOffer(offer, for: offerUri)
		// Build OfferedDocModel array from configurations
		let docTypes: [OfferedDocModel] = zip(credentialConfigurations, configuration).map { credentialConfiguration, documentIssuanceConfiguration in

			return makeOfferedDocModel(
				from: credentialConfiguration,
				credentialOptions: documentIssuanceConfiguration.credentialOptions,
				keyOptions: documentIssuanceConfiguration.keyOptions
			)
		}
		// Delegate to issueDocumentsByOfferUrl
		return try await issueDocumentsByOfferUrl(
			offerUri: offerUri,
			docTypes: docTypes,
			authorized: nil,
			documentId: nil,
			txCodeValue: nil,
			promptMessage: promptMessage,
			additionalAuthorizationParameters: additionalAuthorizationParameters
		)
	}

	/// Issue documents by offer URI.
	/// - Parameters:
	///   - offerUri: url with offer
	///   - docTypes: offered doc models available to be issued. Contains key options (secure are name and other options)
	///   - txCodeValue: Transaction code given to user (if available)
	///   - promptMessage: prompt message for biometric authentication (optional)
	///   - issuanceTransactionIds: Stable log IDs per offered document, shared across retries. When omitted, each attempt uses its document IDs.
	///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR) (optional)
	/// - Returns: Array of issued and stored documents
	func issueDocumentsByOfferUrl(offerUri: String, docTypes: [OfferedDocModel], authorized: AuthorizedRequest?, storedAuthorizationLifetime: AuthorizationLifetime? = nil, forceRefreshToken: Bool = false, documentId: String?, txCodeValue: String? = nil, promptMessage: String? = nil, backgroundOnly: Bool = false, issuanceTransactionIds: [String]? = nil, additionalAuthorizationParameters: [String: String]? = nil) async throws -> DocumentIssuanceResult {
		if let issuanceTransactionIds, issuanceTransactionIds.count != docTypes.count {
			throw WalletError(description: "Expected one issuance transaction ID per offered document", code: .internalError)
		}
		if docTypes.isEmpty { return DocumentIssuanceResult(documents: [], failures: []) }
		guard let offer = Self.credentialOffer(for: offerUri) else {
			throw WalletError(description: "Offer URI not resolved: \(offerUri)", code: .offerResolutionFailed)
		}
		var preparedIssuances: [(service: OpenId4VciService, request: IssueRequest)] = []
		var transactionIds = [String]()
		let operations: [@Sendable () async throws -> WalletStorage.Document]
		do {
			for (i, docTypeModel) in docTypes.enumerated() {
				guard let docTypeIdentifier = docTypeModel.docTypeIdentifier else {
					throw WalletError(description: "Invalid offered document: \(docTypeModel.credentialConfigurationIdentifier)", code: .invalidQueryResolution)
				}
				let svc = try OpenId4VciService(uiCulture: uiCulture,  config: config, networking: networking, storage: storage, storageService: storageService, trustConfig: trustConfig, statusNetworking: statusNetworking, localAuthenticationContext: localAuthenticationContext)
				if let documentId { logger.info("Resolved offer to update a document", metadata: ["document.id": "\(String(describing: documentId), sensitivity: .sensitive)"]) }
				let id = UUID().uuidString
				let transactionId = issuanceTransactionIds?[i] ?? id
				transactionIds.append(transactionId)
				await logIssuanceTransaction(id: transactionId, status: .notCompleted, requested: 1,
					issuerName: offer.credentialIssuerMetadata.display.map(\.displayMetadata).getName(uiCulture),
					issuerIdentifier: offer.credentialIssuerIdentifier.url.absoluteString, reissuance: documentId != nil, isUserTriggered: !backgroundOnly)
				let issueReq = try await svc.prepareIssuing(id: id, docTypeIdentifier: docTypeIdentifier, displayName: i > 0 ? nil : docTypes.map(\.displayName).joined(separator: ", "), credentialOptions: docTypeModel.credentialOptions, keyOptions: docTypeModel.keyOptions, disablePrompt: i > 0, promptMessage: promptMessage, offer: offer)
				preparedIssuances.append((svc, issueReq))
			}
			let authService = preparedIssuances[0].service
			let (auth, issuer, credentialInfos, wrpVciWarnings) = try await authService.authorizeOffer(
				offerUri: offerUri,
				docTypeModels: docTypes,
				txCodeValue: txCodeValue,
				authorized: authorized,
				forceRefreshToken: forceRefreshToken,
				backgroundOnly: backgroundOnly,
				additionalAuthorizationParameters: additionalAuthorizationParameters ?? [:]
			)
			wrpIssuerWarnings = wrpVciWarnings
			wrpIssuerPolicy = await authService.wrpIssuerPolicy
			let lifetimeSource: AuthorizationLifetimeSource = await authService.usedStoredAuthorization ? .inherited(storedAuthorizationLifetime) : .authorization
			let clientId = await issuer.config.client.id
			let issuerIdentifier = offer.credentialIssuerIdentifier.url.absoluteString
			let issuerName = offer.credentialIssuerMetadata.display.map(\.displayMetadata).getName(uiCulture) ?? issuerIdentifier
			let issuerLogoUrl = offer.credentialIssuerMetadata.display.map(\.displayMetadata).getLogo(uiCulture)?.uri?.absoluteString
			operations = preparedIssuances.enumerated().map { i, prepared in
				let transactionId = transactionIds[i]
				return {
					do {
						var issueReq = prepared.request
						let (bindingKeys, publicKeys) = try await prepared.service.initSecurityKeys(credentialInfos[i], clientId: clientId, issueReq: &issueReq)
						let docData = try await prepared.service.issueDocumentByOfferUrl(issuer: issuer, offer: offer, authorizedOutcome: auth, configuration: credentialInfos[i], bindingKeys: bindingKeys, publicKeys: publicKeys, promptMessage: promptMessage)
						return try await self.finalizeIssuing(issueOutcome: docData, docType: docTypes[i].docTypeOrVct, format: credentialInfos[i].format, issueReq: issueReq, deleteId: documentId, issuer: issuer, issuerName: issuerName, issuerIdentifier: issuerIdentifier, issuerLogoUrl: issuerLogoUrl, transactionId: transactionId, lifetimeSource: lifetimeSource)
					} catch {
						await self.logIssuanceFailure(ids: [transactionId], error: error)
						throw error
					}
				}
			}
		} catch {
			await logIssuanceFailure(ids: transactionIds, error: error)
			throw error
		}
		// Each operation logs its own failure. Keep aggregation outside the setup catch
		// so an all-failed result cannot replace those errors with the first failure.
		let outcomes = await Self.collectIssuanceOutcomes(operations)
		return try DocumentIssuanceResult(outcomes: outcomes, configurations: docTypes.map(\.credentialConfigurationIdentifier), docTypes: docTypes.map(\.docTypeOrVct))
	}

	/// A document failure must not cancel siblings that may already have stored credentials.
	static func collectIssuanceOutcomes<Value: Sendable>(_ operations: [@Sendable () async throws -> Value]) async -> [Result<Value, Error>] {
		await withTaskGroup(of: (Int, Result<Value, Error>).self) { group in
			for (index, operation) in operations.enumerated() {
				group.addTask {
					do { return (index, .success(try await operation())) }
					catch { return (index, .failure(error)) }
				}
			}
			var outcomes = [Int: Result<Value, Error>]()
			for await (index, outcome) in group { outcomes[index] = outcome }
			return operations.indices.map { outcomes[$0]! }
		}
	}

	func getCredentialConfiguration(credentialIssuerIdentifier: String, issuerDisplay: [Display], credentialsSupported: [CredentialConfigurationIdentifier: CredentialSupported], identifier: String?, docType: String?, vct: String?, batchCredentialIssuance: BatchCredentialIssuance?, dpopSigningAlgValuesSupported: [String]?, clientAttestationPopSigningAlgValuesSupported: [String]?) throws -> CredentialConfiguration {
		if case let credentials = credentialsSupported.filter({ if case .msoMdoc(let msoMdocCred) = $0.value, docType != nil || identifier != nil, msoMdocCred.docType == docType || docType == nil, $0.key.value == identifier || identifier == nil { true } else { false } }), let credential = credentials.first(where: { !$0.key.value.hasSuffix("_deferred")}) ?? credentials.first, case let .msoMdoc(msoMdocConf) = credential.value {
			logger.info("msoMdoc cryptographic suites: \(msoMdocConf.credentialSigningAlgValuesSupported)", metadata: ["credential.scope": "\(String(describing: msoMdocConf.scope), sensitivity: .sensitive)"])
			let proofTypesSupported = msoMdocConf.proofTypesSupported ?? [:]
			let (jwtProofType, _, _, supportsAttestationProofType, supportsJwtProofTypeWithAttestation) = resolveProofTypeAttestationSupport(proofTypesSupported: proofTypesSupported)
			let supportsPlainJwtProof = jwtProofType != nil && !supportsJwtProofTypeWithAttestation
			let useAttestation = config.keyAttestationsConfig != nil && supportsAttestationProofType
			let signingAlgorithms = resolveProofSigningAlgorithms(proofTypesSupported: proofTypesSupported, useAttestation: useAttestation)
			let credentialMetadata = msoMdocConf.credentialMetadata
			let issuerDisplayMetadata = issuerDisplay.map(\.displayMetadata)
			let displayMetadata = credentialMetadata?.display.map(\.displayMetadata) ?? []
			let claims = credentialMetadata?.claims ?? []
			let defaultCredentialOptions = try resolveCredentialOptions(
				batchCredentialIssuance: batchCredentialIssuance,
				credentialReusePolicy: credentialMetadata?.credentialReusePolicy)
			return CredentialConfiguration(
				configurationIdentifier: credential.key,
				credentialIssuerIdentifier: credentialIssuerIdentifier,
				docType: msoMdocConf.docType,
				vct: nil,
				scope: msoMdocConf.scope,
				supportsAttestationProofType: supportsAttestationProofType,
				supportsJwtProofTypeWithAttestation: supportsJwtProofTypeWithAttestation,
				supportsPlainJwtProof: supportsPlainJwtProof,
				credentialSigningAlgValuesSupported: signingAlgorithms,
				jwtProofSigningAlgValuesSupported: jwtProofType?.algorithms,
				dpopSigningAlgValuesSupported: dpopSigningAlgValuesSupported,
				clientAttestationPopSigningAlgValuesSupported: clientAttestationPopSigningAlgValuesSupported,
				issuerDisplay: issuerDisplayMetadata,
				display: displayMetadata,
				claims: claims,
				credentialMetadata: credentialMetadata,
				format: .cbor,
				defaultCredentialOptions: defaultCredentialOptions)
		} else if case let credentials = credentialsSupported.filter({ if case .sdJwtVc(let sdJwtVc) = $0.value, vct != nil || identifier != nil, sdJwtVc.vct == vct || vct == nil, $0.key.value == identifier || identifier == nil { true } else { false } }), let credential = credentials.first(where: { !$0.key.value.hasSuffix("_deferred")}) ?? credentials.first, case let .sdJwtVc(sdJwtVc) = credential.value {
			logger.info("sdJwtVc cryptographic suites: \(sdJwtVc.credentialSigningAlgValuesSupported)", metadata: [
				"credential.type": "\(sdJwtVc.vct ?? "", sensitivity: .sensitive)",
				"credential.id": "\(String(describing: credential.key.value), sensitivity: .sensitive)"
			])
			let proofTypesSupported = sdJwtVc.proofTypesSupported ?? [:]
			let (jwtProofType, _, _, supportsAttestationProofType, supportsJwtProofTypeWithAttestation) = resolveProofTypeAttestationSupport(proofTypesSupported: proofTypesSupported)
			let supportsPlainJwtProof = jwtProofType != nil && !supportsJwtProofTypeWithAttestation
			let useAttestation = config.keyAttestationsConfig != nil && supportsAttestationProofType
			let signingAlgorithms = resolveProofSigningAlgorithms(proofTypesSupported: proofTypesSupported, useAttestation: useAttestation)
			let credentialMetadata = sdJwtVc.credentialMetadata
			let issuerDisplayMetadata = issuerDisplay.map(\.displayMetadata)
			let displayMetadata = credentialMetadata?.display.map(\.displayMetadata) ?? []
			let claims = credentialMetadata?.claims ?? []
			let defaultCredentialOptions = try resolveCredentialOptions(
				batchCredentialIssuance: batchCredentialIssuance,
				credentialReusePolicy: credentialMetadata?.credentialReusePolicy)
			return CredentialConfiguration(
				configurationIdentifier: credential.key,
				credentialIssuerIdentifier: credentialIssuerIdentifier,
				docType: nil,
				vct: sdJwtVc.vct,
				scope: sdJwtVc.scope,
				supportsAttestationProofType: supportsAttestationProofType,
				supportsJwtProofTypeWithAttestation: supportsJwtProofTypeWithAttestation,
				supportsPlainJwtProof: supportsPlainJwtProof,
				credentialSigningAlgValuesSupported: signingAlgorithms,
				jwtProofSigningAlgValuesSupported: jwtProofType?.algorithms,
				dpopSigningAlgValuesSupported: dpopSigningAlgValuesSupported,
				clientAttestationPopSigningAlgValuesSupported: clientAttestationPopSigningAlgValuesSupported,
				issuerDisplay: issuerDisplayMetadata,
				display: displayMetadata,
				claims: claims,
				credentialMetadata: credentialMetadata,
				format: .sdjwt,
				defaultCredentialOptions: defaultCredentialOptions)
		}
		let requestedParams = [docType.map { "docType: \($0)" }, vct.map { "vct: \($0)" }, identifier.map { "identifier: \($0)" }].compactMap { $0 }.joined(separator: ", ")
		logger.error("No matching credential configuration found", metadata: [
			"requested.parameters": "\(String(describing: requestedParams), sensitivity: .sensitive)",
			"available.credentials": "\(credentialsSupported.keys.map(\.value).joined(separator: ", "), sensitivity: .sensitive)"
		])
		throw WalletError(description: "Issuer does not support the requested credential with \(requestedParams).", code: .invalidQueryResolution)
	}

	func buildCredentialOffer(for docTypeIdentifiers: [DocTypeIdentifier]) async throws -> ([CredentialConfiguration], CredentialOffer) {
		let (credentialIssuerIdentifier, metaData) = try await resolveIssuerMetadata()
		guard let authorizationServer = metaData.authorizationServers?.first else {
			throw WalletError(description: "Invalid authorization server - no authorization server found", code: .authorizationFailed)
		}
		let authorizationServerMetadata = try await Self.resolveAuthorizationServerMetadata(url: authorizationServer, networking: networking)
		var credentialConfigurations: [CredentialConfiguration] = []
		var configurationIdentifiers: [CredentialConfigurationIdentifier] = []
		for docTypeIdentifier in docTypeIdentifiers {
			let configuration = try buildCredentialConfiguration(
				docTypeIdentifier: docTypeIdentifier,
				credentialIssuerIdentifier: credentialIssuerIdentifier,
				metaData: metaData,
				authorizationServerMetadata: authorizationServerMetadata
			)
			credentialConfigurations.append(configuration)
			configurationIdentifiers.append(configuration.configurationIdentifier)
		}
		let offer = try CredentialOffer(
			credentialIssuerIdentifier: credentialIssuerIdentifier,
			credentialIssuerMetadata: metaData,
			credentialConfigurationIdentifiers: configurationIdentifiers,
			grants: nil,
			authorizationServerMetadata: authorizationServerMetadata
		)
		return (credentialConfigurations, offer)
	}

	func buildCredentialConfiguration(docTypeIdentifier: DocTypeIdentifier, credentialIssuerIdentifier: CredentialIssuerId, metaData: CredentialIssuerMetadata, authorizationServerMetadata: IdentityAndAccessManagementMetadata) throws -> CredentialConfiguration {
		try getCredentialConfiguration(credentialIssuerIdentifier: credentialIssuerIdentifier.url.absoluteString, issuerDisplay: metaData.display, credentialsSupported: metaData.credentialsSupported, identifier: docTypeIdentifier.configurationIdentifier, docType: docTypeIdentifier.docType, vct: docTypeIdentifier.vct, batchCredentialIssuance: metaData.batchCredentialIssuance, dpopSigningAlgValuesSupported: authorizationServerMetadata.dpopSigningAlgValuesSupported?.map(\.name), clientAttestationPopSigningAlgValuesSupported: authorizationServerMetadata.clientAttestationPopSigningAlgValuesSupported?.map(\.name))
	}

	func makeOfferedDocModel(from config: CredentialConfiguration, credentialOptions: CredentialOptions?, keyOptions: KeyOptions?) -> OfferedDocModel {
		OfferedDocModel(credentialConfigurationIdentifier: config.configurationIdentifier.value, docType: config.docType, vct: config.vct, scope: config.scope ?? "", identifier: config.configurationIdentifier.value, displayName: config.display.getName(uiCulture) ?? config.docType ?? config.vct ?? config.scope ?? "", algValuesSupported: config.credentialSigningAlgValuesSupported, claims: config.claims, credentialMetadata: config.credentialMetadata, credentialOptions: credentialOptions ?? config.defaultCredentialOptions, keyOptions: keyOptions)
	}

	func getCredentialOfferedModels(credentialsSupported: [CredentialConfigurationIdentifier: CredentialSupported], batchCredentialIssuance: BatchCredentialIssuance?) throws -> [(identifier: CredentialConfigurationIdentifier, scope: String?, offered: OfferedDocModel)] {
		var credentialInfos: [(identifier: CredentialConfigurationIdentifier, scope: String?, offered: OfferedDocModel)] = []
		for credential in credentialsSupported {
			if case .msoMdoc(let msoMdocCred) = credential.value {
				let dco = try resolveCredentialOptions(batchCredentialIssuance: batchCredentialIssuance, credentialReusePolicy: msoMdocCred.credentialMetadata?.credentialReusePolicy)
				let offered = OfferedDocModel(credentialConfigurationIdentifier: credential.key.value, docType: msoMdocCred.docType, vct: nil, scope: msoMdocCred.scope, identifier: credential.key.value, displayName: msoMdocCred.credentialMetadata?.display.map(\.displayMetadata).getName(uiCulture) ?? msoMdocCred.docType, algValuesSupported: msoMdocCred.credentialSigningAlgValuesSupported, claims: msoMdocCred.credentialMetadata?.claims ?? [], credentialMetadata: msoMdocCred.credentialMetadata, credentialOptions: dco, keyOptions: nil)
				credentialInfos.append((identifier: credential.key, scope: msoMdocCred.scope, offered: offered))
			} else if case .sdJwtVc(let sdJwtVc) = credential.value {
				let dco = try resolveCredentialOptions(batchCredentialIssuance: batchCredentialIssuance, credentialReusePolicy: sdJwtVc.credentialMetadata?.credentialReusePolicy)
				let offered = OfferedDocModel(credentialConfigurationIdentifier: credential.key.value, docType: nil, vct: sdJwtVc.vct, scope: sdJwtVc.scope, identifier: credential.key.value, displayName: sdJwtVc.credentialMetadata?.display.map(\.displayMetadata).getName(uiCulture) ?? "", algValuesSupported: sdJwtVc.credentialSigningAlgValuesSupported, claims: sdJwtVc.credentialMetadata?.claims ?? [], credentialMetadata: sdJwtVc.credentialMetadata, credentialOptions: dco, keyOptions: nil)
				credentialInfos.append((identifier: credential.key, scope: sdJwtVc.scope, offered: offered))
			}
		}
		return credentialInfos
	}

	private func authorizeRequestWithAuthCodeUseCase(issuer: Issuer, offer: CredentialOffer, additionalAuthorizationParameters: [String: String]) async throws -> AuthorizeRequestOutcome {
		let pushedAuthorizationRequestEndpoint = if case let .oidc(metaData) = offer.authorizationServerMetadata, let endpoint = metaData.pushedAuthorizationRequestEndpoint { endpoint } else if case let .oauth(metaData) = offer.authorizationServerMetadata, let endpoint = metaData.pushedAuthorizationRequestEndpoint { endpoint } else { "" }
		if config.parUsage.required && pushedAuthorizationRequestEndpoint.isEmpty {
			logger.info("PAR not supported, Pushed Authorization Request Endpoint is nil")
		}
		logger.info("Sending pushed authorization request", metadata: ["authorization.endpoint": "\(String(describing: pushedAuthorizationRequestEndpoint), sensitivity: .sensitive)"])
		let parPlaced = try await issuer.prepareAuthorizationRequest(
			credentialOffer: offer,
			additionalAuthorizationParameters: additionalAuthorizationParameters
		)

		logger.info("Sent pushed authorization request", metadata: ["authorization.url": "\(String(describing: parPlaced.authorizationCodeURL), sensitivity: .sensitive)"])
		let authResult = try await loginUserAndGetAuthCode(authorizationCodeURL: parPlaced.authorizationCodeURL.url)
		logger.info("--> [AUTHORIZATION] Authorization code retrieved")
		switch authResult {
		case .code(let authorizationCode, let serverState, let iss):
			return .authorized(try await handleAuthorizationCode(issuer: issuer, offer: offer, request: parPlaced, authorizationCode: authorizationCode, serverState: serverState, iss: iss))
		case .presentation_request(let url):
			return .presentation_request(url, parPlaced)
		}
	}

	/// Returns the state of the authorization response. RFC 6749 Section 4.1.2 requires it, because the wallet always sends a state.
	static func authorizationResponseState(_ serverState: String?) throws -> String {
		guard let serverState else {
			throw WalletError(description: "Authorization response does not include a state", code: .authorizationFailed)
		}
		return serverState
	}

	private func handleAuthorizationCode(issuer: Issuer, offer: CredentialOffer, request: AuthorizationRequested, authorizationCode: String, serverState: String?, iss: String?) async throws -> AuthorizedRequest {
		let typedAuthorizationCode = try AuthorizationCode(value: authorizationCode)
		let authorized = try await issuer.authorizeWithAuthorizationCode(serverState: try Self.authorizationResponseState(serverState), request: request, authorizationCode: typedAuthorizationCode, authorizationDetailsInTokenRequest: .doNotInclude, grant: try offer.grants ?? .authorizationCode(try Grants.AuthorizationCode(authorizationServer: nil)), issuerFromRedirect: iss.flatMap(URL.init(string:)))
		logger.info("--> [AUTHORIZATION] Authorization code exchanged for access token")
		_ = authorized.accessToken.isExpired(issued: authorized.timeStamp, at: Date().timeIntervalSinceReferenceDate)
		return authorized
	}

	private struct PlainJwtProofFallback: Error {
		let bindingKeys: [BindingKey]
	}

	/// Retry proof generation only when the attestation callback explicitly supplies eligible plain JWT keys.
	static func withPlainJwtProofFallback<Result: Sendable>(bindingKeys: [BindingKey],
		request: @Sendable ([BindingKey]) async throws -> Result) async throws -> Result {
		do {
			return try await request(bindingKeys)
		} catch let fallback as PlainJwtProofFallback {
			try Task.checkCancellation()
			return try await request(fallback.bindingKeys)
		}
	}

	private static func submissionUseCase(_ authorized: AuthorizedRequest, issuer: Issuer, configuration: CredentialConfiguration, bindingKeys: [BindingKey], publicKeys: [Data], dpopKeyId: String?, logger: Logger) async throws -> IssuanceOutcome {

		let payload: IssuanceRequestPayload
		if let credentialIdentifiers = authorized.credentialIdentifiers, !credentialIdentifiers.isEmpty {
			guard let credentialIdentifier = credentialIdentifiers[configuration.configurationIdentifier]?.first else {
				throw WalletError(description: "No credential identifier for requested configuration", code: .issuanceRequestFailed)
			}
			payload = .identifierBased(credentialConfigurationIdentifier:configuration.configurationIdentifier, credentialIdentifier: credentialIdentifier)
		} else {
			payload = .configurationBased(credentialConfigurationIdentifier: configuration.configurationIdentifier)
		}

		let requestOutcome = try await Self.withPlainJwtProofFallback(bindingKeys: bindingKeys) { keys in
			try await issuer.requestCredential(request: authorized, bindingKeys: keys, requestPayload: payload) { Issuer.createResponseEncryptionSpec($0) }
		}
		switch requestOutcome {
		case .success(let response):
			if let result = response.credentialResponses.first {
				switch result {
				case .deferred(let transactionId, let interval):
					logger.info("Credential issuance deferred, interval: \(interval) seconds", metadata: ["transaction.id": "\(String(describing: transactionId), sensitivity: .sensitive)"])
					// Prepare model for deferred issuance
					let derKeyData: Data? = if let encryptionSpec = await issuer.deferredResponseEncryptionSpec, let key = encryptionSpec.privateKey { try secCall { SecKeyCopyExternalRepresentation(key, $0)} as Data } else { nil }
					let deferredModel = await DeferredIssuanceModel(deferredCredentialEndpoint: try Self.deferredCredentialEndpoint(of: issuer.issuerMetadata), transactionId: transactionId, publicKeys: publicKeys, derKeyData: derKeyData, timeStamp: authorized.timeStamp, interval: interval, dpopKeyId: dpopKeyId)
					return .deferred(deferredModel, configuration, authorized)
				case .issued(_, _, let notificationId, _):
					let credentials =  response.credentialResponses.compactMap { if case let .issued(_, cr, _, _) = $0 { cr } else { nil } }
					return try await Self.handleCredentialResponse(credentials: credentials, publicKeys: publicKeys, configuration: configuration, authorized: authorized, notificationId: notificationId, logger: logger)
				}
			} else {
				throw WalletError(description: "No credential response results available", code: .issuanceRequestFailed)
			}
		case .invalidProof(let errorDescription):
			throw WalletError(description: "Issuer error: " + (errorDescription ?? "The proof is invalid"), code: .issuanceRequestFailed)
		case .failed(let error):
			throw WalletError(description: error.localizedDescription, code: .issuanceRequestFailed, innerError: error)
		}
	}

	/// The issuer metadata must have a deferred credential endpoint when the issuer defers issuance.
	static func deferredCredentialEndpoint(of metadata: CredentialIssuerMetadata) throws -> CredentialIssuerEndpoint {
		guard let endpoint = metadata.deferredCredentialEndpoint else {
			throw WalletError(description: "The issuer deferred issuance but has no deferred credential endpoint", code: .issuanceRequestFailed)
		}
		return endpoint
	}

	/// Each issued credential binds to one of the keys in the request (OpenID4VCI section 8.3).
	static func bindingKey(_ publicKeys: [Data], at index: Int) throws -> Data {
		guard publicKeys.indices.contains(index) else {
			throw WalletError(description: "The issuer returned more credentials than the request had keys", code: .issuanceRequestFailed)
		}
		return publicKeys[index]
	}

	static func handleCredentialResponse(credentials: [Credential], publicKeys: [Data], configuration: CredentialConfiguration, authorized: AuthorizedRequest, notificationId: String?, logger: Logger) async throws -> IssuanceOutcome {
		let toData: (String) -> Data = { str in
			if configuration.format == .cbor { return Data(base64URLEncoded: str) ?? Data() } else { return str.data(using: .utf8) ?? Data() }
		}
		let issued: [String] = try credentials.flatMap { credential in
		if case let .string(str) = credential  {
			return [str]
		} else if case let .json(json) = credential, json.type == .array, json.first != nil {
			let compactParser = CompactParser()
			let parseJsonToJwt = { (json: JSON) -> String in
				do { return try compactParser.stringFromJwsJsonObject(json) }
				catch { return json.stringValue }
			}
			return json.map { parseJsonToJwt($0.1["credential"]) }
		} else {
			throw WalletError(description: "Invalid credential", code: .issuanceRequestFailed)
		} }
		let credData: [(Data, Data)] = try issued.enumerated().map { index, str in (toData(str), try bindingKey(publicKeys, at: index)) }
		logger.notice("Credential response processed")
		return .issued(credData, configuration, authorized, notificationId: notificationId)
	}

	/// Request a deferred issuance based on a stored deferred document. On success, the deferred document is replaced with the issued document.
	///
	/// If issuance is still pending, the updated deferred document is saved and published.
	/// - Parameters:
	///   - deferredDoc: A stored document with deferred status
	///   - credentialOptions: Credential options specifying batch size and credential policy for the deferred document
	///   - keyOptions: Key options (secure area name and other options) for the document issuing (optional)
	/// - Returns: The issued document in case it was approved in the backend and the deferred data are valid, otherwise the updated deferred document
	@discardableResult public func requestDeferredIssuance(deferredDoc: WalletStorage.Document, credentialOptions: CredentialOptions, keyOptions: KeyOptions? = nil) async throws -> WalletStorage.Document {
		await logIssuanceTransaction(id: deferredDoc.id, status: .notCompleted, requested: 1,
			errorMessage: "Issuance deferred")
		do {
			guard deferredDoc.status == .deferred else { throw WalletError(description: "Invalid document status for deferred issuance: \(deferredDoc.status)", code: .internalError) }
			let model = try JSONDecoder().decode(DeferredIssuanceModel.self, from: deferredDoc.data)
			guard let docMetadata = DocMetadata(from: deferredDoc.metadata) else {
				throw WalletError(description: "Deferred issuance document metadata is missing", code: .internalError)
			}
			let usedCredentialOptions = try await validateCredentialOptions(docTypeIdentifier: .identifier(docMetadata.configurationIdentifier), credentialOptions: credentialOptions)
			let issueReq = try IssueRequest(id: deferredDoc.id, credentialOptions: usedCredentialOptions, keyOptions: keyOptions ?? docMetadata.keyOptions)
			let (outcome, issuer) = try await pollDeferredIssuance(model: model, docMetadata: docMetadata)
			let lifetimeSource = AuthorizationLifetimeSource.inherited(docMetadata.storedAuthorizationLifetime)
			if case .deferred(let model, _, let authorized) = outcome {
				let authorizedData = try JSONEncoder().encode(AuthorizedRequestData(from: authorized, lifetimeSource: lifetimeSource))
				let metadata = docMetadata.replacingAuthorizedRequestData(authorizedData)
				let updated = WalletStorage.Document(id: deferredDoc.id, docType: deferredDoc.docType, docDataFormat: deferredDoc.docDataFormat, data: try JSONEncoder().encode(model), docKeyInfo: deferredDoc.docKeyInfo, createdAt: deferredDoc.createdAt, modifiedAt: Date(), metadata: try JSONEncoder().encode(metadata), displayName: deferredDoc.displayName, status: .deferred)
				try await endIssueDocument(updated, batch: nil)
				await storage.appendDocModel(updated, uiCulture: uiCulture)
				await storage.refreshPublishedVars()
				return updated
			}
			guard case .issued(_, _, _, _) = outcome else { return deferredDoc }
			return try await finalizeIssuing(issueOutcome: outcome, docType: deferredDoc.docType, format: deferredDoc.docDataFormat, issueReq: issueReq, deleteId: nil, issuer: issuer, lifetimeSource: lifetimeSource)
		} catch {
			await logIssuanceFailure(ids: [deferredDoc.id], error: error)
			throw error
		}
	}

	private func pollDeferredIssuance(model: DeferredIssuanceModel, docMetadata: DocMetadata) async throws -> (outcome: IssuanceOutcome, issuer: Issuer) {
		guard let authorizedRequestData = docMetadata.authorizedRequestData,
			  let decodedAuthorized = try? JSONDecoder().decode(AuthorizedRequestData.self, from: authorizedRequestData) else {
			throw WalletError(description: "Deferred issuance authorized request data is missing", code: .internalError)
		}
		let authorized = decodedAuthorized.toAuthorizedRequest()
		let (credentialConfigurations, _) = try await buildCredentialOffer(for: [.identifier(docMetadata.configurationIdentifier)])
		guard let configuration = credentialConfigurations.first else {
			throw WalletError(description: "Deferred issuance credential configuration could not be resolved", code: .internalError)
		}
		let issuer = try await getIssuerForDeferred(data: model, configuration: configuration)
		let currentAuthorization = try await refreshAuthorization(issuer: issuer, authorized: authorized, configuration: configuration, forceRefreshToken: false)
		func poll(authorized: AuthorizedRequest) async throws -> IssuanceOutcome {
			try await deferredCredentialUseCase(issuer: issuer, authorized: authorized, transactionId: model.transactionId, publicKeys: model.publicKeys, derKeyData: model.derKeyData, dpopKeyId: model.dpopKeyId, configuration: configuration)
		}
		do {
			return (outcome: try await poll(authorized: currentAuthorization), issuer: issuer)
		} catch CredentialIssuanceError.invalidToken where currentAuthorization.refreshToken?.refreshToken != nil {
			logger.info("Deferred issuance access token rejected; refreshing authorization")
		} catch CredentialIssuanceError.requestFailed(let code, let error, let description) where (400..<500).contains(code) {
			logger.error("Deferred issuance authentication failure with status code \(code)", metadata: [
				"error": "\(String(describing: error), sensitivity: .sensitive)",
				"description": "\(description ?? "", sensitivity: .sensitive)"
			])
		} catch PostError.requestError(let code, let error) where (400..<500).contains(code) {
			logger.error("Deferred issuance authentication failure with status code \(code)", metadata: ["error": "\(String(describing: error), sensitivity: .sensitive)"])
		}
		let refreshedAuthorization = try await refreshAuthorization(issuer: issuer, authorized: currentAuthorization, configuration: configuration, forceRefreshToken: true)
		return (outcome: try await poll(authorized: refreshedAuthorization), issuer: issuer)
	}

	private func refreshAuthorization(issuer: Issuer, authorized: AuthorizedRequest, configuration: CredentialConfiguration, forceRefreshToken: Bool) async throws -> AuthorizedRequest {
		guard authorized.isAccessTokenExpired() || forceRefreshToken,
			let refreshToken = authorized.refreshToken, let previousToken = refreshToken.refreshToken else { return authorized }
		if let refreshTokenExpiresIn = refreshToken.expiresIn,
		   authorized.isRefreshTokenExpired(clock: Date.now.timeIntervalSinceReferenceDate) {
			logger.info("Issuance refresh token expired", metadata: ["expires.at": "\(Date(timeIntervalSinceReferenceDate: authorized.timeStamp + refreshTokenExpiresIn), sensitivity: .sensitive)"])
		}
		let vciConfig = try await config.toOpenId4VCIConfig(
			credentialIssuerId: configuration.credentialIssuerIdentifier,
			clientAttestationPopSigningAlgValuesSupported: configuration.clientAttestationPopSigningAlgValuesSupported?.map { JWSAlgorithm(name: $0) },
			context: localAuthenticationContext
		)
		let refreshedAuthorized = try await issuer.refresh(client: vciConfig.client, authorizedRequest: authorized, dPopNonce: nil)
		logger.info("Refreshed authorized request for issuance")
		guard refreshedAuthorized.refreshToken?.refreshToken == nil else { return refreshedAuthorized }

		// A refresh response may omit the refresh token. Keep the prior token and its original expiry.
		let elapsed = refreshedAuthorized.timeStamp - authorized.timeStamp
		let retainedToken = try IssuanceRefreshToken(
			refreshToken: previousToken,
			expiresIn: refreshedAuthorized.refreshToken?.expiresIn ?? refreshToken.expiresIn.map { $0 - elapsed },
			authorizationExpiresIn: refreshedAuthorized.refreshToken?.authorizationExpiresIn
				?? refreshToken.authorizationExpiresIn.map { $0 - elapsed }
		)
		return AuthorizedRequest(accessToken: refreshedAuthorized.accessToken, refreshToken: retainedToken,
			credentialIdentifiers: refreshedAuthorized.credentialIdentifiers, timeStamp: refreshedAuthorized.timeStamp,
			dPopNonce: refreshedAuthorized.dPopNonce, grantType: refreshedAuthorized.grantType)
	}

	/// Resume pending issuance. Supports dynamic issuance scenario
	///
	/// The caller does not need to reload documents, storage manager collections are updated.
	/// - Parameters:
	///   - pendingDoc: A temporary document with pending status
	///   - webUrl: The authorization URL returned from the presentation service (for dynamic issuance)
	///   - credentialOptions: Credential options specifying batch size and credential policy for the pending document
	///   - keyOptions: Key options (secure area name and other options) for the document issuing (optional)
	/// - Returns: The issued document in case it was approved in the backend and the pendingDoc data are valid, otherwise a pendingDoc status document
	@discardableResult public func resumePendingIssuance(pendingDoc: WalletStorage.Document, webUrl: URL?, credentialOptions: CredentialOptions, keyOptions: KeyOptions? = nil) async throws -> WalletStorage.Document {
		await logIssuanceTransaction(id: pendingDoc.id, status: .notCompleted, requested: 1,
			errorMessage: "Issuance pending")
		do {
			guard pendingDoc.status == .pending, let docTypeIdentifier = pendingDoc.docTypeIdentifier else { throw WalletError(description: "Invalid document status for pending issuance: \(pendingDoc.status)", code: .internalError)}
			let usedCredentialOptions = try await validateCredentialOptions(docTypeIdentifier: docTypeIdentifier, credentialOptions: credentialOptions)
			var issueReq = try await prepareIssuing(id: pendingDoc.id, docTypeIdentifier: docTypeIdentifier, displayName: nil, credentialOptions: usedCredentialOptions, keyOptions: keyOptions, disablePrompt: true, promptMessage: nil)
			let (outcome, issuer) = try await resumePendingIssuance(pendingDoc: pendingDoc, webUrl: webUrl, issueReq: &issueReq)
			if case .pending(_) = outcome { return pendingDoc }
			let res = try await finalizeIssuing(issueOutcome: outcome, docType: pendingDoc.docType, format: pendingDoc.docDataFormat, issueReq: issueReq, deleteId: nil, issuer: issuer)
			return res
		} catch {
			await logIssuanceFailure(ids: [pendingDoc.id], error: error)
			throw error
		}
	}

	private func resumePendingIssuance(pendingDoc: WalletStorage.Document, webUrl: URL?, issueReq: inout IssueRequest) async throws -> (outcome: IssuanceOutcome, issuer: Issuer) {
		let model = try JSONDecoder().decode(PendingIssuanceModel.self, from: pendingDoc.data)
		guard case .presentation_request_url(_) = model.pendingReason else {
			throw WalletError(description: "Unknown pending reason: \(model.pendingReason)", code: .internalError)
		}
		guard let webUrl else {
			throw WalletError(description: "Web URL not specified", code: .authorizationFailed)
		}
		let asWeb = try await loginUserAndGetAuthCode(authorizationCodeURL: webUrl)
		guard case .code(let authorizationCode, let serverState, let iss) = asWeb else {
			throw WalletError(description: "Pending issuance not authorized", code: .authorizationFailed)
		}
		guard let offer = Self.credentialOffer(for: model.metadataKey) else {
			throw WalletError(description: "Pending issuance cannot be completed", code: .internalError)
		}
		let issuer = try await getIssuer(offer: offer)
		let clientId = await issuer.config.client.id
		logger.info("Starting credential issuance", metadata: ["configuration.id": "\(String(describing: model.configuration.configurationIdentifier.value), sensitivity: .sensitive)"])
		let pkceVerifier = try PKCEVerifier(codeVerifier: model.pckeCodeVerifier, codeVerifierMethod: model.pckeCodeVerifierMethod)
		// Append client_id if missing from the redirect URL (fixes presentation-during-issuance flow, see #376)
		var authCodeUrlString = webUrl.absoluteString
		if var components = URLComponents(url: webUrl, resolvingAgainstBaseURL: false),
		   !(components.queryItems ?? []).contains(where: { $0.name == AuthorizationCodeURL.PARAM_CLIENT_ID }) {
			var items = components.queryItems ?? []
			items.append(URLQueryItem(name: AuthorizationCodeURL.PARAM_CLIENT_ID, value: clientId))
			components.queryItems = items
			if let updatedUrl = components.string { authCodeUrlString = updatedUrl }
		}
		let authorizationCodeURL = try AuthorizationCodeURL(urlString: authCodeUrlString)
		let request = AuthorizationRequested(
			credentials: [try .init(value: model.configuration.configurationIdentifier.value)],
			authorizationCodeURL: authorizationCodeURL, pkceVerifier: pkceVerifier, state: model.state,
			configurationIds: [model.configuration.configurationIdentifier],
			expectedIssuer: offer.authorizationServerMetadata.issuerURL,
			issParameterRequired: offer.authorizationServerMetadata.issParameterSupported
		)
		let authorized = try await issuer.authorizeWithAuthorizationCode(
			serverState: try Self.authorizationResponseState(serverState), request: request,
			authorizationCode: try AuthorizationCode(value: authorizationCode),
			grant: try offer.grants ?? .authorizationCode(try Grants.AuthorizationCode(authorizationServer: nil)),
			issuerFromRedirect: iss.flatMap(URL.init(string:))
		)
		let (bindingKeys, publicKeys) = try await initSecurityKeys(model.configuration, clientId: clientId, issueReq: &issueReq)
		let res = try await Self.submissionUseCase(authorized, issuer: issuer, configuration: model.configuration, bindingKeys: bindingKeys, publicKeys: publicKeys, dpopKeyId: dpopKeyId(configuration: model.configuration), logger: logger)
		return (outcome: res, issuer: issuer)
	}

	private func deferredCredentialUseCase(issuer: Issuer, authorized: AuthorizedRequest, transactionId: TransactionId, publicKeys: [Data], derKeyData: Data?, dpopKeyId: String?, configuration: CredentialConfiguration) async throws -> IssuanceOutcome {
		logger.info("Received a deferred issuance response; retrying issuance", metadata: ["transaction.id": "\(String(describing: transactionId.value), sensitivity: .sensitive)"])
		let isResponseEncryptionSupported = if case .notSupported = await issuer.issuerMetadata.credentialResponseEncryption { false } else { true }
		if let derKeyData, isResponseEncryptionSupported {
			await issuer.setDeferredResponseEncryptionSpec(Issuer.createResponseEncryptionSpec(issuer.issuerMetadata.credentialResponseEncryption, privateKeyData: derKeyData))
		}
		// The library encrypts the request with the key from the issuer metadata, as for the credential request.
		let deferredRequestResponse = try await issuer.requestDeferredCredential(request: authorized, transactionId: transactionId, dPopNonce: nil)
		switch deferredRequestResponse {
		case .issued(let credential):
			return try await Self.handleCredentialResponse(credentials: [credential], publicKeys: publicKeys, configuration: configuration, authorized: authorized, notificationId: nil, logger: logger)
		case .issuancePending(let transactionId, let interval):
			logger.info("Credential not ready yet. Try after \(interval)")
			let deferredModel = await DeferredIssuanceModel(deferredCredentialEndpoint: try Self.deferredCredentialEndpoint(of: issuer.issuerMetadata), transactionId: transactionId, publicKeys: publicKeys, derKeyData: derKeyData, timeStamp: authorized.timeStamp, interval: interval, dpopKeyId: dpopKeyId)
			return .deferred(deferredModel, configuration, authorized)
		case .issuanceStillPending(let interval):
			logger.info("Credential still not ready. Try again after \(interval)")
			let deferredModel = await DeferredIssuanceModel(deferredCredentialEndpoint: try Self.deferredCredentialEndpoint(of: issuer.issuerMetadata), transactionId: transactionId, publicKeys: publicKeys, derKeyData: derKeyData, timeStamp: authorized.timeStamp, interval: interval, dpopKeyId: dpopKeyId)
			return .deferred(deferredModel, configuration, authorized)
		case .errored(_, let errorDescription):
			throw WalletError(description: "\(errorDescription ?? "Something went wrong with your deferred request response")", code: .issuanceRequestFailed)
		}
	}

	private func loginUserAndGetAuthCode(authorizationCodeURL: URL) async throws -> AsWebOutcome {
		let redirectURL = try await config.authorizationFlowHandler.authorize(authorizationURL: authorizationCodeURL, redirectURI: config.authFlowRedirectionURI)
		let isAuthorizationResponse = redirectURL.scheme?.lowercased() == config.authFlowRedirectionURI.scheme?.lowercased()
		if !isAuthorizationResponse, let schemes = Bundle.main.getURLSchemas(), schemes.first(where: { redirectURL.absoluteString.hasPrefix($0 + "://") }) != nil {
			// dynamic issuing case
			self.logger.info("Received dynamic issuance redirect", metadata: ["redirect.url": "\(String(describing: redirectURL), sensitivity: .sensitive)"])
			return .presentation_request(redirectURL)
		} else if let code = redirectURL.getQueryStringParameter("code") {
			self.logger.info("Authorization code received")
			let state = redirectURL.getQueryStringParameter("state")
			let iss = redirectURL.getQueryStringParameter("iss")
			return .code(code, state: state, iss: iss)
		} else {
			throw WalletError(description: "Authorization response does not include a code", code: .authorizationFailed)
		}
	}

	/// Find a signing algorithm that is supported by both the secure area and the credential issuer
	private func findCompatibleSigningAlgorithm(algSupported: [JWSAlgorithm.AlgorithmType], keyOptions: inout KeyOptions?) throws -> MdocDataModel18013.SigningAlgorithm {
		let secureAreasSupportedAlgorithms = Set(SecureAreaRegistry.shared.values.flatMap { type(of: $0).supportedEcCurves.map { $0.defaultSigningAlgorithm } }).sorted(by: {$0.order < $1.order})

		// Check if user has specified a preferred curve in keyOptions
		if let preferredCurve = keyOptions?.curve {
			let preferredAlgorithm = preferredCurve.defaultSigningAlgorithm
			let preferredAlgType = Self.mapToJWSAlgorithmType(preferredAlgorithm)
			if let preferredAlgType, algSupported.contains(preferredAlgType) {
				return preferredAlgorithm
			}
		}
		// Otherwise, find the first compatible algorithm from the supported list
		for algorithm in secureAreasSupportedAlgorithms {
			if let algType = Self.mapToJWSAlgorithmType(algorithm), algSupported.contains(algType), let compatibleCurve = Self.getCompatibleCurve(for: algorithm) {
				if keyOptions == nil {
					keyOptions = KeyOptions(curve: compatibleCurve)
				} else {
					keyOptions?.curve = compatibleCurve
				}
				return algorithm
			}
		}
		throw WalletError(description: "Unable to find supported signing algorithm. Credential issuer supports: \(algSupported.map(\.rawValue)), secure area supports: \(secureAreasSupportedAlgorithms.map(\.rawValue))", code: .unsupportedAlgorithm)
	}

	/// Get a compatible curve for the given signing algorithm
	static func getCompatibleCurve(for algorithm: MdocDataModel18013.SigningAlgorithm) -> CoseEcCurve? {
		switch algorithm {
		case .ES256: .P256; case .ES384: .P384; case .ES512: .P521; case .EDDSA: .ED25519
		case .UNSET: nil
		}
	}

	/// Map MdocDataModel18013.SigningAlgorithm to JWSAlgorithm.AlgorithmType, handling casing differences
	static func mapToJWSAlgorithmType(_ algorithm: MdocDataModel18013.SigningAlgorithm) -> JWSAlgorithm.AlgorithmType? {
		switch algorithm {
		case .ES256: .ES256; case .ES384: .ES384; case .ES512: .ES512; case .EDDSA: .EdDSA  // Handle the casing difference: EDDSA -> EdDSA
		default: nil
		}
	}

	/// The issuer can return a credential for only a prefix of the keys in the request.
	static func removeUnusedIssuanceKeys(for request: IssueRequest, credentialCount: Int) async throws {
		let secureArea = request.secureArea
		let keyStorage = await secureArea.getStorage()
		var keyRecord = try await keyStorage.readKeyInfo(id: request.id)
		let dataKey = kSecValueData as String
		guard var batchInfo = KeyBatchInfo(from: keyRecord[dataKey]), credentialCount > 0, credentialCount <= batchInfo.batchSize else {
			throw WalletError(description: "Issued credentials do not match the stored key batch", code: .internalError)
		}
		let unusedCount = batchInfo.batchSize - credentialCount
		guard unusedCount > 0 else { return }
		batchInfo.usedCounts.removeLast(unusedCount)
		guard let encoded = batchInfo.toData() else {
			throw WalletError(description: "Failed to encode the issued key batch", code: .internalError)
		}
		// Keep the full batch recorded until deletion succeeds so a retry can finish it.
		try await secureArea.deleteKeyBatch(id: request.id, startIndex: credentialCount, batchSize: unusedCount)
		keyRecord[dataKey] = encoded
		if keyStorage is KeyChainSecureKeyStorage {
			// Preserve key metadata while excluding the item identity attributes from the write.
			let writableAttributes: Set<String> = [dataKey, kSecAttrDescription as String, kSecAttrComment as String]
			keyRecord = keyRecord.filter { writableAttributes.contains($0.key) }
		}
		try await keyStorage.writeKeyInfo(id: request.id, dict: keyRecord)
	}

	func finalizeIssuing(issueOutcome: IssuanceOutcome, docType: String?, format: DocDataFormat, issueReq: IssueRequest, deleteId: String?, issuer: (any IssuerType)? = nil, issuerName: String? = nil, issuerIdentifier: String? = nil, issuerLogoUrl: String? = nil, transactionId: String? = nil, lifetimeSource: AuthorizationLifetimeSource = .authorization) async throws -> WalletStorage.Document  {
		let transactionId = transactionId ?? issueReq.id
		var issuedNotificationId: String? = nil
		var issuedAuthorizedRequest: AuthorizedRequest? = nil
		if issuanceLogs[transactionId] == nil {
			await logIssuanceTransaction(id: transactionId, status: .notCompleted, requested: 1,
				issuerName: issuerName, issuerIdentifier: issuerIdentifier, reissuance: deleteId != nil)
		}
		do {
			var dataToSave: Data; var docTypeToSave = ""
			var docMetadata: DocMetadata; var displayName: String?
			let pds = issueOutcome.pendingOrDeferredStatus
			var batch: [WalletStorage.Document]?
			var publicKeys: [Data] = []
			var mandatoryClaims: [ClaimPath] = []
			var dkInfo = DocKeyInfo(secureAreaName: issueReq.secureAreaName, batchSize: 0, credentialPolicy: issueReq.credentialOptions.credentialPolicy)
			switch issueOutcome {
			case .issued(let dataPairs, let cc, let authorized, let notificationId):
				// Capture for potential failure notification outside switch scope
				issuedNotificationId = notificationId
				issuedAuthorizedRequest = authorized
				guard dataPairs.first != nil else { throw WalletError(description: "Empty issued data array", code: .internalError) }
				try Self.validateIssuedCredentialTypes(dataPairs.map(\.data), format: format, configuration: cc)
				dataToSave = issueOutcome.getDataToSave(index: 0, format: format)
				docMetadata = cc.convertToDocMetadata(authorized: authorized, lifetimeSource: lifetimeSource, keyOptions: issueReq.keyOptions, credentialOptions: issueReq.credentialOptions)
				mandatoryClaims = cc.claims.filter { $0.mandatory == true }.map(\.path)
				let docTypeOrVctOrScope = docType ?? cc.docType ?? cc.scope ?? ""
				dkInfo.batchSize = dataPairs.count
				docTypeToSave = if format == .cbor, dataToSave.count > 0 { (try IssuerSigned(data: [UInt8](dataToSave))).issuerAuth.mso.docType } else if format == .sdjwt, dataToSave.count > 0 { SdJwtUtils.getVctFromSdJwt(docData: dataToSave) ?? docTypeOrVctOrScope } else { docTypeOrVctOrScope }
				displayName = cc.display.getName(uiCulture)
				if dataPairs.count > 0 {
					batch = (0..<dataPairs.count).map { WalletStorage.Document(id: issueReq.id, docType: docTypeToSave, docDataFormat: format, data: issueOutcome.getDataToSave(index: $0, format: format), docKeyInfo: nil, createdAt: Date(), metadata: nil, displayName: displayName, status: .issued) }
					publicKeys = dataPairs.map(\.publicKey)
				}
			case .deferred(let deferredIssuanceModel, let cc, let authorized):
				dataToSave = try JSONEncoder().encode(deferredIssuanceModel)
				docMetadata = cc.convertToDocMetadata(authorized: authorized, lifetimeSource: lifetimeSource, keyOptions: issueReq.keyOptions, credentialOptions: issueReq.credentialOptions)
				docTypeToSave = docType ?? "DEFERRED"
				displayName = cc.display.getName(uiCulture)
			case .pending(let pendingAuthModel):
				dataToSave = try JSONEncoder().encode(pendingAuthModel)
				docMetadata = pendingAuthModel.configuration.convertToDocMetadata()
				docTypeToSave = docType ?? "PENDING"
				displayName = pendingAuthModel.configuration.display.getName(uiCulture)
			}
			// Download credential display images eagerly at issuance time.
			docMetadata = await docMetadata.downloadingDisplayImages(networking: networking)
			let newDocStatus: WalletStorage.DocumentStatus = issueOutcome.isDeferred ? .deferred : (issueOutcome.isPending ? .pending : .issued)
			let newDocument = WalletStorage.Document(id: issueReq.id, docType: docTypeToSave, docDataFormat: format, data: dataToSave, docKeyInfo: dkInfo.toData(), createdAt: Date(), metadata: docMetadata.toData(), displayName: displayName, status: newDocStatus)
			if newDocStatus == .pending {
				await logIssuanceTransaction(id: transactionId, status: .notCompleted, requested: 1,
					issuerName: issuerName, issuerIdentifier: issuerIdentifier, reissuance: deleteId != nil, errorMessage: "Issuance pending")
				await storage.appendDocModel(newDocument, uiCulture: uiCulture)
				return newDocument
			}
			if newDocStatus == .issued {
				try await validateIssuedDocuments(newDocument, batch: batch, publicKeys: publicKeys, mandatoryClaims: mandatoryClaims)
				try await Self.removeUnusedIssuanceKeys(for: issueReq, credentialCount: dkInfo.batchSize)
			}
			if let deleteId, storage.getDocumentModel(id: deleteId) != nil { try await storage.deleteDocument(id: deleteId, status: .issued) }
			try await endIssueDocument(newDocument, batch: batch)
			await storage.appendDocModel(newDocument, uiCulture: uiCulture)
			await storage.refreshPublishedVars()
			if pds == nil { try await storage.removePendingOrDeferredDoc(id: issueReq.id) }
			// Each transaction represents one attestation, regardless of its credential batch size.
			let wasCompleted = newDocStatus == .issued
			await logIssuanceTransaction(id: transactionId, status: wasCompleted ? .completed : .notCompleted,
				requested: 1, issued: wasCompleted ? 1 : 0, credentialIdentifiers: wasCompleted ? [newDocument.docType] : [],
				issuerName: issuerName, issuerIdentifier: issuerIdentifier, reissuance: deleteId != nil,
				errorMessage: wasCompleted ? nil : "Issuance deferred")
			// Notify issuer of successful credential acceptance (fire-and-forget, after storage completes)
			if let notificationId = issuedNotificationId, let authorized = issuedAuthorizedRequest, let issuer {
				sendIssuanceNotification(issuer: issuer, authorized: authorized, notificationId: notificationId, event: .credentialAccepted)
			}
			return newDocument
		} catch {
			// Notify issuer of credential failure if the issuer sent a notification_id (fire-and-forget)
			if let notificationId = issuedNotificationId, let authorized = issuedAuthorizedRequest, let issuer {
				sendIssuanceNotification(issuer: issuer, authorized: authorized, notificationId: notificationId, event: .credentialFailure, eventDescription: error.localizedDescription)
			}
			await logIssuanceTransaction(id: transactionId, status: .notCompleted, requested: 1,
				issuerName: issuerName, issuerIdentifier: issuerIdentifier, reissuance: deleteId != nil, errorMessage: error.localizedDescription)
			throw error
		}
	}

	/// Removes the characters that OpenID4VCI 1.0, section 11.1, does not allow in `event_description`.
	static func notificationDescription(_ text: String?) -> String? {
		text.map { String(String.UnicodeScalarView($0.unicodeScalars.filter { (0x20...0x7E).contains($0.value) && $0 != "\"" && $0 != "\\" })) }
	}

	private func sendIssuanceNotification(issuer: any IssuerType, authorized: AuthorizedRequest, notificationId: String, event: NotifiedEvent, eventDescription: String? = nil) {
		Task {
			do {
				let notifId = try NotificationId(value: notificationId)
				try await issuer.notify(
					authorizedRequest: authorized,
					notification: NotificationObject(id: notifId, event: event, eventDescription: Self.notificationDescription(eventDescription)),
					dPopNonce: nil
				)
				logger.info("Issuance notification sent: \(event)", metadata: ["notification.id": "\(String(describing: notificationId), sensitivity: .sensitive)"])
			} catch {
				logger.warning("Issuance notification failed (non-blocking)", metadata: ["error": "\(String(describing: error), sensitivity: .sensitive)"])
			}
		}
	}

	private func logIssuanceTransaction(id: String, status: TransactionResult, requested: Int, issued: Int = 0,
		credentialIdentifiers: [String] = [], issuerName: String? = nil, issuerIdentifier: String? = nil, reissuance: Bool = false, isUserTriggered: Bool? = nil, errorMessage: String? = nil) async {
		let previous = issuanceLogs[id]
		let previousDetails: TransactionEntry.CredentialIssuanceDetails?
		switch previous {
		case .credentialIssuance(let value)?: previousDetails = value.details
		case .credentialReissuance(let value)?: previousDetails = value.details
		default: previousDetails = nil
		}
		let details = TransactionEntry.CredentialIssuanceDetails(
			credentialNumberRequested: requested, credentialNumberIssued: issued,
			credentialIdentifier: credentialIdentifiers,
			isUserTriggered: isUserTriggered ?? previousDetails?.isUserTriggered,
			interactingPartyName: (wrpIssuerPolicy.flatMap { TransactionLogUtils.interactingPartyName($0) } ?? issuerName).map { .init(lang: "en", content: $0) } ?? previousDetails?.interactingPartyName,
			interactingPartyIdentifier: (wrpIssuerPolicy?.sub ?? issuerIdentifier).map { TransactionLogUtils.toQualifiedIdentifier($0) } ?? previousDetails?.interactingPartyIdentifier,
			interactingPartyType: TransactionLogUtils.interactingPartyType(wrpIssuerPolicy) ?? previousDetails?.interactingPartyType,
			interactingPartyContact: wrpIssuerPolicy.flatMap { TransactionLogUtils.interactingPartyContact($0) } ?? previousDetails?.interactingPartyContact)
		let entry: TransactionEntry
		if reissuance || previous?.transactionType == .credentialReissuance {
			entry = .credentialReissuance(.init(transactionIdentifier: "issuance:" + id, time: previous?.time ?? Date(),
				transactionResult: status, reasonOfNoncompletion: errorMessage, details: details))
		} else {
			entry = .credentialIssuance(.init(transactionIdentifier: "issuance:" + id, time: previous?.time ?? Date(),
				transactionResult: status, reasonOfNoncompletion: errorMessage, details: details))
		}
		issuanceLogs[id] = entry
		do { try await transactionLogger?.log(transaction: entry) }
		catch { logger.error("Failed to log issuance transaction", metadata: ["error": "\(String(describing: error), sensitivity: .sensitive)"]) }
	}

	private func logIssuanceFailure(ids: [String], error: Error) async {
		for id in ids {
			guard let entry = issuanceLogs[id], entry.transactionResult != .completed else { continue }
			let details: TransactionEntry.CredentialIssuanceDetails
			switch entry {
			case .credentialIssuance(let value): details = value.details
			case .credentialReissuance(let value): details = value.details
			default: continue
			}
			await logIssuanceTransaction(id: id, status: .notCompleted, requested: 1,
				issued: 0, credentialIdentifiers: details.credentialIdentifier,
				issuerName: details.interactingPartyName?.content,
				errorMessage: error.localizedDescription)
		}
	}

	/// Checks that each issued credential has the doc type or vct of the requested credential configuration.
	static func validateIssuedCredentialTypes(_ credentials: [Data], format: DocDataFormat, configuration: CredentialConfiguration) throws {
		guard let requestedType = format == .cbor ? configuration.docType : configuration.vct else { return }
		for credential in credentials {
			let issuedType: String? = try format == .cbor ? IssuerSigned(data: [UInt8](credential)).issuerAuth.mso.docType : SdJwtUtils.getVctFromSdJwt(docData: credential)
			guard issuedType == requestedType else {
				throw WalletError(description: "Issued credential type \"\(issuedType ?? "")\" does not match the requested type \"\(requestedType)\"", code: .issuanceRequestFailed)
			}
		}
	}

	func validateIssuedDocuments(_ issued: WalletStorage.Document, batch: [WalletStorage.Document]?, publicKeys: [Data], mandatoryClaims: [ClaimPath] = []) async throws {
		var pkCoseKeys = publicKeys.compactMap { try? CoseKey(data: [UInt8]($0)) }
		guard pkCoseKeys.count == publicKeys.count else { throw WalletError(description: "Failed to parse public keys", code: .internalError) }
		for doc in (batch ?? [issued]) {
			if doc.docDataFormat == .cbor {
				let iss = try IssuerSigned(data: [UInt8](doc.data))
				do {
					try await iss.validate(docType: doc.docType, trustValidator: trustConfig.issuerTrustManager(for: doc.docType),
						trustPolicy: trustConfig.policy(for: doc.docType), publicCoseKeys: &pkCoseKeys)
				} catch {
					try Task.checkCancellation()
					throw Self.mapMdocValidationError(error)
				}
				try Task.checkCancellation()
			} else if doc.docDataFormat == .sdjwt {
				try await validateIssuedSdJwt(doc, publicCoseKeys: &pkCoseKeys)
			}
			if config.rejectMissingMandatoryClaims { try Self.requireMandatoryClaims(mandatoryClaims, in: doc) }
		}
	}

	/// Throws ``WalletError`` with code `.issuanceRequestFailed` when the credential does not contain a mandatory claim.
	static func requireMandatoryClaims(_ mandatoryClaims: [ClaimPath], in doc: WalletStorage.Document) throws {
		let missing = missingMandatoryClaims(doc, mandatoryClaims: mandatoryClaims)
		guard missing.isEmpty else {
			let names = missing.map(\.dottedName).joined(separator: ", ")
			throw WalletError(description: "Issued credential is missing mandatory claims: \(names)", code: .issuanceRequestFailed)
		}
	}

	/// Returns the mandatory claim paths that select no claim in the credential.
	/// Processing follows OpenID4VCI 1.0, Appendix C.1.1 (SD-JWT VC) and Appendix C.2.1 (mso_mdoc).
	static func missingMandatoryClaims(_ doc: WalletStorage.Document, mandatoryClaims: [ClaimPath]) -> [ClaimPath] {
		switch doc.docDataFormat {
		case .cbor:
			guard let issuerSigned = try? IssuerSigned(data: [UInt8](doc.data)) else { return mandatoryClaims }
			let nameSpaces = issuerSigned.issuerNameSpaces?.nameSpaces ?? [:]
			return mandatoryClaims.filter { !selectsClaim($0, in: nameSpaces) }
		case .sdjwt:
			guard let json = SdJwtUtils.recreateSdJwtClaims(docData: doc.data)?.json else { return mandatoryClaims }
			return mandatoryClaims.filter { !selectsClaim($0, in: json) }
		}
	}

	/// Processes a claims path pointer on a JSON-based credential (OpenID4VCI 1.0, Appendix C.1.1).
	/// Returns false when the processing returns an error.
	static func selectsClaim(_ path: ClaimPath, in root: JSON) -> Bool {
		var selected = [root]
		for component in path.value {
			switch component {
			case .claim(let name):
				guard selected.allSatisfy({ $0.type == .dictionary }) else { return false }
				selected = selected.compactMap { $0.dictionaryValue[name] }
			case .allArrayElements:
				guard selected.allSatisfy({ $0.type == .array }) else { return false }
				selected = selected.flatMap(\.arrayValue)
			case .arrayElement(let index):
				guard index >= 0, selected.allSatisfy({ $0.type == .array }) else { return false }
				selected = selected.compactMap { index < $0.arrayValue.count ? $0.arrayValue[index] : nil }
			}
			if selected.isEmpty { return false }
		}
		return true
	}

	/// Processes a claims path pointer on an mso_mdoc credential (OpenID4VCI 1.0, Appendix C.2.1).
	/// Returns false when the processing returns an error.
	static func selectsClaim(_ path: ClaimPath, in nameSpaces: [NameSpace: [IssuerSignedItem]]) -> Bool {
		guard path.value.count >= 2, case .claim(let nameSpace) = path.value[0], case .claim(let identifier) = path.value[1],
			let item = nameSpaces[nameSpace]?.first(where: { $0.elementIdentifier == identifier }) else { return false }
		var selected = [item.elementValue]
		for component in path.value.dropFirst(2) {
			let arrays = selected.compactMap { if case .array(let array) = $0 { array } else { nil } }
			let maps = selected.compactMap { if case .map(let map) = $0 { map } else { nil } }
			switch component {
			case .arrayElement(let index) where index >= 0 && arrays.count == selected.count:
				selected = arrays.compactMap { index < $0.count ? $0[index] : nil }
			case .arrayElement(let index) where maps.count == selected.count:
				selected = maps.compactMap { $0[CBOR(integerLiteral: index)] }
			case .claim(let key) where maps.count == selected.count:
				selected = maps.compactMap { $0[.utf8String(key)] }
			case .allArrayElements where arrays.count == selected.count:
				selected = arrays.flatMap { $0 }
			default:
				return false
			}
			if selected.isEmpty { return false }
		}
		return true
	}

	private func validateIssuedSdJwt(_ document: WalletStorage.Document, publicCoseKeys: inout [CoseKey]) async throws {
		guard let serialized = String(data: document.data, encoding: .utf8) else {
			throw WalletError(description: "Failed to decode SD-JWT credential data", code: .issuanceRequestFailed)
		}
		try validateSdJwtBindingKeys(serialized, publicCoseKeys: &publicCoseKeys)
		let expectedIssuer = try expectedSdJwtIssuerURL()
		let signedSdJwt = try CompactParser().getSignedSdJwt(serialisedString: serialized)
		try Self.validateSdJwtIssuerSignatureAlgorithm(signedSdJwt.jwt.protectedHeader.algorithm)
		let hasX5c = !(signedSdJwt.jwt.protectedHeader.x509CertificateChain ?? []).isEmpty
		try validateSdJwtIssuer(serialized, expectedIssuer: expectedIssuer, requireIssuer: !hasX5c)
		let verifier = SDJWTVerifier(sdJwt: signedSdJwt)
		// Determine the issuer public key: prefer x5c certificate chain, fall back to metadata
		let issuerKey: any KeyExpressible
		if let x5cChain = signedSdJwt.jwt.protectedHeader.x509CertificateChain, !x5cChain.isEmpty {
			try await validateSdJwtIssuerTrust(x5cChain: x5cChain, docType: document.docType)
			issuerKey = try getIssuerKey(from: x5cChain)
		} else {
			try validateSdJwtMetadataKeyIssuer(expectedIssuer, docType: document.docType)
			let metadataFetcher = SdJwtVcIssuerMetaDataFetcher(session: SdJwtIssuerNetworking(networking: networking))
			let metadata = try await metadataFetcher.fetchIssuerMetaData(issuer: expectedIssuer)
			// A kid is recommended, not required (SD-JWT VC, JWT VC Issuer Metadata).
			issuerKey = try SdJwtIssuerKeySelector.select(
				from: metadata?.jwks ?? [],
				keyID: signedSdJwt.jwt.protectedHeader.keyID,
				headerKey: signedSdJwt.jwt.protectedHeader.jwk
			)
		}
		let result = try verifier.verifyIssuance(
			issuersSignatureVerifier: { jws in try SignatureVerifier(signedJWT: jws, publicKey: issuerKey) },
			claimVerifier: { nbf, exp, _, _ in ClaimsVerifier(nbf: nbf, exp: exp) }
		)
		try validateVerificationResult(result)
	}

	static func validateSdJwtIssuerSignatureAlgorithm(_ algorithm: JSONWebAlgorithms.SigningAlgorithm?) throws {
		guard let algorithm else {
			throw WalletError(
				description: "Issued SD-JWT is missing an issuer signature algorithm",
				code: .unsupportedAlgorithm
			)
		}
		switch algorithm {
		case .RS256, .RS384, .RS512,
			 .ES256, .ES384, .ES512, .ES256K,
			 .PS256, .PS384, .PS512,
			 .EdDSA:
			return
		case .HS256, .HS384, .HS512, .none, .invalid:
			throw WalletError(
				description: "Unsupported issued SD-JWT issuer signature algorithm: \(algorithm.rawValue)",
				code: .unsupportedAlgorithm,
				context: ["algorithm": algorithm.rawValue]
			)
		}
	}

	private func validateSdJwtBindingKeys(_ serialized: String, publicCoseKeys: inout [CoseKey]) throws {
		let cnfKeys = try SdJwtUtils.parseCnfBindingKeys(fromSerializedCredential: serialized)
		let availableKeys = publicCoseKeys.map(\.x963Representation)
		for key in cnfKeys {
			guard let x = Data(base64URLEncoded: key.x), let y = Data(base64URLEncoded: key.y) else {
				throw WalletError(description: "Issued SD-JWT cnf JWK has invalid key coordinates", code: .issuanceRequestFailed)
			}
			let keyX963 = MdocDataModel18013.CoseKey.x963Representation(x: x, y: y)
			let index = availableKeys.firstIndex(of: keyX963)
			if let index {
				publicCoseKeys.remove(at: index)
			} else {
				throw WalletError(description: "Failed to find matching public key for SD-JWT cnf binding key", code: .issuanceRequestFailed)
			}
		}
	}

	private func validateVerificationResult(_ result: Result<SignedSDJWT, any Error>) throws {
		guard case .success = result else {
			let error = switch result {
			case .failure(let error): error
			case .success: WalletError(description: "Unexpected SD-JWT verification result", code: .internalError)
			}
			throw error
		}
	}

	private func expectedSdJwtIssuerURL() throws -> URL {
		guard let issuer = config.credentialIssuerURL, let issuerURL = URL(string: issuer) else {
			throw WalletError(description: "credentialIssuerURL must be a valid URL to verify SD-JWT credentials", code: .internalError)
		}
		return issuerURL
	}

	private func validateSdJwtIssuer(_ serialized: String, expectedIssuer: URL, requireIssuer: Bool = true) throws {
		let (_, payload, _) = SdJwtUtils.extractJWTParts(serialized)
		guard let payloadData = Data(base64URLEncoded: payload) else {
			throw WalletError(description: "Failed to decode SD-JWT payload", code: .issuanceRequestFailed)
		}
		let payloadJson = try JSON(data: payloadData)
		guard let issuer = payloadJson["iss"].string else {
			if requireIssuer { throw WalletError(description: "Issued SD-JWT is missing a valid issuer", code: .issuanceRequestFailed) }
			return // If issuer is not required, skip validation
		}
		guard let issuerURL = URL(string: issuer) else {
			throw WalletError(description: "Issued SD-JWT is missing a valid issuer", code: .issuanceRequestFailed)
		}
		if normalized(url: issuerURL) != normalized(url: expectedIssuer) {
			logger.warning("Issued SD-JWT issuer does not match expected issuer", metadata: [
				"issuer.url": "\(issuerURL.absoluteString, sensitivity: .sensitive)",
				"expected.issuer.url": "\(expectedIssuer.absoluteString, sensitivity: .sensitive)"
			])
		}
	}
	/// Returns the public key from the leaf certificate.
	private func getIssuerKey(from x5cChain: [String]) throws -> SecKey {
		let certsData = x5cChain.compactMap { Data(base64Encoded: $0) }
		guard certsData.count == x5cChain.count else {
			throw WalletError(description: "Invalid base64 encoding in SD-JWT x5c certificate chain", code: .issuanceRequestFailed)
		}
		let secCerts = certsData.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
		guard secCerts.count == certsData.count else {
			throw WalletError(description: "Failed to parse certificates in SD-JWT x5c chain", code: .issuanceRequestFailed)
		}
		// Extract public key from the leaf certificate
		guard let secKey = SecCertificateCopyKey(secCerts[0]) else {
			throw WalletError(description: "Unable to extract public key from SD-JWT x5c leaf certificate", code: .issuanceRequestFailed)
		}
		return secKey
	}

	static func mapMdocValidationError(_ error: MsoValidationError) -> any Error {
		func trustFailureReasons(in error: MsoValidationError) -> [String] {
			switch error {
			case .issuerTrustFailed(let reason): [reason]
			case .multipleErrors(let errors): errors.flatMap { trustFailureReasons(in: $0) }
			default: []
			}
		}
		guard trustFailureReasons(in: error) == [trustEvaluationUnavailableReason] else { return error }
		return WalletError(description: trustEvaluationUnavailableReason, code: .trustEvaluationUnavailable, innerError: error)
	}

	// iso18013-security exposes an unavailable ETSI trust evaluation only via this reason.
	private static let trustEvaluationUnavailableReason = "Certificate chain validation could not be evaluated"

	/// Validates the issued SD-JWT's x5c certificate chain against the configured issuer trust manager.
	private func validateSdJwtIssuerTrust(x5cChain: [String], docType: String) async throws {
		let chainData = x5cChain.compactMap { Data(base64Encoded: $0) }
		guard chainData.count == x5cChain.count else {
			throw WalletError(description: "Invalid base64 encoding in SD-JWT x5c certificate chain", code: .issuanceRequestFailed)
		}
		let (trusted, reason) = await trustConfig.issuerTrustManager(for: docType).validateCertTrustPath(chain: chainData)
		try Task.checkCancellation()
		guard !trusted, trustConfig.policy(for: docType) == .enforce else { return }
		if reason == Self.trustEvaluationUnavailableReason {
			throw WalletError(description: Self.trustEvaluationUnavailableReason, code: .trustEvaluationUnavailable)
		}
		var message = "Issued SD-JWT issuer certificate chain is not trusted"
		if let reason { message += ": \(reason)" }
		throw WalletError(description: message, code: .trustError)
	}

	/// An issued SD-JWT without x5c is an issuer trust failure, unless its issuer may use metadata keys for the doc type.
	private func validateSdJwtMetadataKeyIssuer(_ issuer: URL, docType: String) throws {
		let issuers = trustConfig.sdJwtMetadataKeyIssuers[docType] ?? []
		guard !issuers.contains(where: { URL(string: $0).map { normalized(url: $0) } == normalized(url: issuer) }) else { return }
		guard trustConfig.policy(for: docType) == .enforce else {
			logger.warning("Issued SD-JWT has no x5c certificate chain and its issuer may not use metadata keys", metadata: [
				"issuer.url": "\(issuer.absoluteString, sensitivity: .sensitive)",
				"credential.type": "\(docType, sensitivity: .sensitive)"
			])
			return
		}
		throw WalletError(description: "Issued SD-JWT has no x5c certificate chain and its issuer may not use JWT VC Issuer Metadata keys for \(docType)", code: .trustError, context: ["issuer": issuer.absoluteString, "docType": docType])
	}

	private func normalized(url: URL) -> String {
		let absoluteString = url.absoluteString
		return absoluteString.hasSuffix("/") ? String(absoluteString.dropLast()) : absoluteString
	}
	func hasIssuerUrl(_ issuerURL: String) -> Bool {
		guard let configURL = config.credentialIssuerURL else { return false }
		// Normalize by removing trailing slashes for comparison
		let normalizedConfig = configURL.hasSuffix("/") ? String(configURL.dropLast()) : configURL
		let normalizedInput = issuerURL.hasSuffix("/") ? String(issuerURL.dropLast()) : issuerURL
		return normalizedConfig == normalizedInput
	}

} // end of OpenId4VCIService

fileprivate extension URL {
	func getQueryStringParameter(_ parameter: String) -> String? {
		guard let url = URLComponents(string: self.absoluteString) else { return nil }
		return url.queryItems?.first(where: { $0.name == parameter })?.value
	}
}

// RFC 9207: OpenID4VCI keeps these accessors internal, so mirror them for requests the kit builds itself
fileprivate extension IdentityAndAccessManagementMetadata {
	var issuerURL: URL? {
		switch self {
		case .oidc(let metaData): metaData.issuer.flatMap(URL.init(string:))
		case .oauth(let metaData): metaData.issuer.flatMap(URL.init(string:))
		}
	}

	var issParameterSupported: Bool {
		switch self {
		case .oidc(let metaData): metaData.authorizationResponseIssParameterSupported ?? false
		case .oauth(let metaData): metaData.authorizationResponseIssParameterSupported ?? false
		}
	}
}

struct OpenID4VCINetworking: Networking {
	let networking: any NetworkingProtocol

	init(networking: any NetworkingProtocol) {
		self.networking = networking
	}

	func data(from url: URL) async throws -> (Data, URLResponse) {
		try await networking.data(from: url)
	}

	func data(for request: URLRequest) async throws -> (Data, URLResponse) {
		try await networking.data(for: request)
	}
}

extension Array where Element == OpenId4VciService {
	public func getByIssuerURL(_ issuerURL: String) async -> OpenId4VciService? {
		for service in self {
			if await service.hasIssuerUrl(issuerURL) {
				return service
			}
		}
		return nil
	}
}

/// Registry for OpenId4VCI services
public final class OpenId4VCIServiceRegistry: @unchecked Sendable {
	public static let shared = OpenId4VCIServiceRegistry()
	private var services: [String: OpenId4VciService] = [:]
	private let lock = NSRecursiveLock()

	private init() {}

	public func register(name: String, service: OpenId4VciService) {
		lock.lock()
		defer { lock.unlock() }
		services[name] = service
	}

	public func get(name: String) -> OpenId4VciService? {
		lock.lock()
		defer { lock.unlock() }
		let service = services[name]
		return service
	}

	public func getAllNames() -> [String] {
		lock.lock()
		defer { lock.unlock() }
		return Array(services.keys)
	}

	public func getAllServices() -> [OpenId4VciService] {
		lock.lock()
		defer { lock.unlock() }
		return Array(services.values)
	}

	public func getByIssuerURL(issuerURL: String) async -> OpenId4VciService? {
		return await getAllServices().getByIssuerURL(issuerURL)
	}
}

fileprivate extension ClaimPath {
	/// The path components joined with a dot, for example `address.postal_code`.
	var dottedName: String { value.map(\.description).joined(separator: ".") }
}
#endif
