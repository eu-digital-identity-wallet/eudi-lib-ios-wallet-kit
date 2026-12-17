/*
Copyright (c) 2026 European Commission

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

		http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

import Foundation
import MdocDataModel18013
import MdocSecurity18013
import MdocDataTransfer18013
import WalletStorage
@preconcurrency import LocalAuthentication
import CryptoKit
import StatiumSwift
import SwiftCBOR
import Logging
import SensitivityAttribute
// ios specific imports
#if canImport(UIKit)
import UIKit
#endif
#if openid4vci
import OpenID4VCI
#endif
import eudi_lib_sdjwt_swift
import struct MdocDataModel18013.StatusList

/// User wallet implementation
public final class EudiWallet: ObservableObject, @unchecked Sendable {
	private static let loggingBootstrapLock = NSLock()
	nonisolated(unsafe) private static var didBootstrapLoggingSystem = false

	/// Storage manager instance
	public private(set) var storage: StorageManager!
	/// Trust Mark manager, available when a Trust Mark source is configured.
	public let trustMarkManager: TrustMarkManager?
	/// Wallet configuration
	public var eudiWalletConfig: EudiWalletConfiguration
	/// Trust configuration describing where trust anchors come from and how trust failures are handled.
	public var trustConfig: TrustConfiguration {
		didSet { statusTokenCache = StatusListTokenCache() }
	}
	/// Status list tokens verified with the current `trustConfig`.
	private var statusTokenCache = StatusListTokenCache()
	#if openid4vp
	/// OpenID4VP configuration
	public var openID4VpConfig: OpenId4VpConfiguration
	#endif

	public var wrpRegistrationValidator: WrpVpRegistrationValidator
	/// transaction logger
	public var transactionLogger: (any TransactionLogger)?
	#if openid4vci
	/// OpenID4VCI issuer parameters
	public private(set) var openID4VciConfigurations: [String: OpenId4VciConfiguration]?
	/// Can be used to set a custom networking client for network requests during OpenID4VCI operations.
	let networkingVci: OpenID4VCINetworking
	#endif

	#if openid4vp
	/// Can be used to set a custom networking client for network requests during OpenID4VP operations.
	let networkingVp: OpenID4VPNetworking
	#endif

	/// Networking service for status list requests of document status and WRPRC checks.
	let statusNetworking: any NetworkingServiceType
	/// Optional model factory type to create custom stronly-typed models
	public private(set) var modelFactory: (any DocClaimsDecodableFactory)?
	/// Ble transfer mode
	public var bleTransferMode: BleTransferMode = .server
	/// Factory for creating BLE transport instances. When nil, default GATT transports are used.
	public var bleTransportFactory: (any BleTransportFactory)?
	/// Repository for zk system parameters, used in mdoc presentation when zk proofs are required.
	public var zkSystemRepository: ZkSystemRepository?
	/// Local authentication context reused by wallet operations.
	public var localAuthenticationContext = ThreadSafeAuthContext()
	/// Whether an OpenID4VP presentation offers a document with no usable credential left, so that it can be renewed after consent.
	public var keepsDocumentNeedingRenewal: (@Sendable (WalletStorage.Document) async -> Bool)?

	#if openid4vp
	public typealias OpenID4VPOptions = OpenId4VpConfiguration
	#else
	public typealias OpenID4VPOptions = Never
	#endif

	#if openid4vci
	public typealias OpenID4VCIOptions = [String: OpenId4VciConfiguration]
	#else
	public typealias OpenID4VCIOptions = Never
	#endif

	/// Initialize a wallet instance using a configuration object.
	/// - Parameters:
	///   - eudiWalletConfig: Wallet configuration containing user preferences and settings.
	///   - trustConfig: Trust configuration describing trust anchors and trust failure handling.
	///   - storageService: The storage service to use for documents. Defaults to KeyChainStorageService.
	///   - openID4VpConfig: OpenID4VP configuration. Omit when the trait is disabled.
	///   - openID4VciConfigurations: Issuer configurations keyed by name. Omit when the trait is disabled.
	///   - networking: The networking Client to use for network requests. Optional.
	///   - statusNetworking: The networking service for status list requests. Optional. Defaults to the settings of `networking` when it is a `URLSession`.
	///   - secureAreas: An array of secure areas. Optional.
	///   - transactionLogger: Transaction logger for logging wallet operations. Optional.
	///   - modelFactory: The factory for creating Mdoc models. Optional.
	///   - zkSystemRepository: Repository for zk system parameters. Optional.
	///   - trustMarkSource: Static information or a dynamic Trust Mark provider. Defaults to disabled.
	/// - Throws: An error if initialization fails.
	public init(
		eudiWalletConfig: EudiWalletConfiguration,
		trustConfig: TrustConfiguration,
		storageService: (any DataStorageService)? = nil,
		openID4VpConfig: OpenID4VPOptions? = nil,
		openID4VciConfigurations: OpenID4VCIOptions? = nil,
		networking: (any NetworkingProtocol)? = nil,
		statusNetworking: (any NetworkingServiceType)? = nil,
		secureAreas: [any SecureArea]? = nil,
		transactionLogger: (any TransactionLogger)? = nil,
		modelFactory: (any DocClaimsDecodableFactory)? = nil,
		zkSystemRepository: ZkSystemRepository? = nil,
		trustMarkSource: TrustMarkSource? = nil
	) throws {
		try Self.validateServiceParams(serviceName: eudiWalletConfig.serviceName)
		#if openid4vci
		try openID4VciConfigurations?.values.forEach(OpenId4VciService.validateConfiguration)
		#endif
		Self.initializeLogging(eudiWalletConfig)
		self.eudiWalletConfig = eudiWalletConfig
		self.trustConfig = trustConfig
		self.trustMarkManager = trustMarkSource.map { TrustMarkManager(source: $0, networking: networking ?? URLSession.shared) }
		self.transactionLogger = transactionLogger
		#if openid4vci
		self.openID4VciConfigurations = openID4VciConfigurations
		self.networkingVci = OpenID4VCINetworking(networking: networking ?? URLSession.shared)
		#endif
		#if openid4vp
		self.openID4VpConfig = openID4VpConfig ?? OpenId4VpConfiguration()
		self.networkingVp = OpenID4VPNetworking(networking: networking ?? URLSession.shared)
		#endif
		let statusNetworking = Self.makeStatusNetworking(statusNetworking, networking: networking)
		self.statusNetworking = statusNetworking
		self.wrpRegistrationValidator = WrpVpRegistrationValidator(trustConfig: trustConfig, statusNetworking: statusNetworking)
		let storageServiceObj = storageService ?? KeyChainStorageService(serviceName: self.eudiWalletConfig.serviceName, accessGroup: self.eudiWalletConfig.accessGroup)
		self.modelFactory = modelFactory
		self.zkSystemRepository = zkSystemRepository
		self.bleTransferMode = eudiWalletConfig.bleTransferMode
		self.bleTransportFactory = eudiWalletConfig.bleTransportFactory
		storage = StorageManager(storageService: storageServiceObj, modelFactory: modelFactory)
		if let secureAreas, !secureAreas.isEmpty {
			for asa in secureAreas { SecureAreaRegistry.shared.register(secureArea: asa) }
		} else {
			// register default secure areas
			let kcSks = KeyChainSecureKeyStorage(serviceName: self.eudiWalletConfig.serviceName, accessGroup: eudiWalletConfig.accessGroup)
			if SecureEnclave.isAvailable { SecureAreaRegistry.shared.register(secureArea: SecureEnclaveSecureArea.create(storage: kcSks)) }
			SecureAreaRegistry.shared.register(secureArea: SoftwareSecureArea.create(storage: kcSks))
		}
		#if openid4vci
		if let openID4VciConfigurations { try registerOpenId4VciServices(openID4VciConfigurations) }
		#endif
	}

	/// Helper method to return a file URL from a file name.
	///
	/// The file is created in the caches directory
	/// - Parameter fileName: A file name
	/// - Returns: Th URL of a log file stored in the caches directory
	nonisolated public static func getLogFileURL(_ fileName: String) throws -> URL? {
		return try FileManager.getCachesDirectory().appendingPathComponent(fileName)
	}

	private static func validateServiceParams(serviceName: String? = nil) throws {
		guard (serviceName?.contains(":") ?? false) == false else {
			let msg = "Not allowed service name, contains : character"
			logger.error("validateServiceParams:\(msg)")
			throw WalletError(description: msg, code: .invalidServiceName)
		}
	}

	/// Get the contents of a log file stored in the caches directory
	/// - Parameter fileName: A file name
	/// - Returns: The file contents
	public func getLogFileContents(_ fileName: String) throws -> String {
		let logFileURL = try Self.getLogFileURL(fileName)
		guard let logFileURL else { throw WalletError(description: "Cannot create URL for file name \(fileName)", code: .fileAccessError) }
		return try String(contentsOf: logFileURL, encoding: .utf8)
	}

	/// Reset a log file stored in the caches directory
	/// - Parameter fileName: A file name
	public func resetLogFile(_ fileName: String) throws {
		let logFileURL = try Self.getLogFileURL(fileName)
		guard let logFileURL else { throw WalletError(description: "Cannot create URL for file name \(fileName)", code: .fileAccessError) }
		try FileManager.default.removeItem(at: logFileURL)
	}

	/// Networking for status list requests: `statusNetworking` when given, else the settings of a `URLSession` `networking`, such as its timeouts.
	/// The copied configuration drops the URL cache and credential storage, so status lists are not stored as with Statium's default ephemeral session.
	static func makeStatusNetworking(_ statusNetworking: (any NetworkingServiceType)?, networking: (any NetworkingProtocol)?) -> any NetworkingServiceType {
		if let statusNetworking { return statusNetworking }
		guard let session = networking as? URLSession, let configuration = session.configuration.copy() as? URLSessionConfiguration else { return NetworkingService() }
		configuration.httpAdditionalHeaders = nil
		configuration.urlCache = nil
		configuration.urlCredentialStorage = nil
		return NetworkingService(configuration: configuration)
	}

	private static func initializeLogging(_ configuration: EudiWalletConfiguration) {
		loggingBootstrapLock.lock()
		defer { loggingBootstrapLock.unlock() }
		guard !didBootstrapLoggingSystem else { return }

		#if canImport(UIKit)
		let logFileName = configuration.logFileName
		#endif
		let osLogSubsystem = configuration.osLogSubsystem
		LoggingSystem.bootstrap { label in
			let fileHandler: FileLogHandler?
			#if canImport(UIKit)
				if let logFileName {
					do {
						let logFileURL = try Self.getLogFileURL(logFileName)
						guard let logFileURL else { throw WalletError(description: "Cannot create URL for file name \(logFileName)", code: .fileAccessError) }
						fileHandler = try FileLogHandler(label: label, localFile: logFileURL)
					} catch { fatalError("Logging setup failed: \(error.localizedDescription)") }
				} else { fileHandler = nil }
			#else
				fileHandler = nil
			#endif
			return WalletLogHandlerFactory.make(
				label: label, osLogSubsystem: osLogSubsystem,
				includeStandardOutput: _isDebugAssertConfiguration(), fileHandler: fileHandler
			)
		}
		didBootstrapLoggingSystem = true
	}

	#if openid4vci
	/// Register OpenID4VCI services for each configuration.
	/// - Parameter configurations: A dictionary of OpenId4VciConfiguration objects keyed by an arbitrary issuer name
	public func registerOpenId4VciServices(_ configurations: [String: OpenId4VciConfiguration]) throws {
		for (name, config) in configurations {
			try registerOpenId4VciService(name: name, config: config)
		}
	}
	/// Resolve a VCI service by name or issuer URL.
	/// - Parameter issuerName: The registered name or issuer URL of the service
	/// - Returns: The resolved `OpenId4VCIService`
	/// - Throws: If no service is registered for the given name or URL
	private func resolveVCIService(issuerName: String) async throws -> OpenId4VciService {
		var vciService = OpenId4VCIServiceRegistry.shared.get(name: issuerName)
		if vciService == nil { vciService = await OpenId4VCIServiceRegistry.shared.getByIssuerURL(issuerURL: issuerName) }
		guard let vciService else {
			throw WalletError(description: "No OpenId4VCI service registered for name \(issuerName)", code: .issuerNotRegistered)
		}

		await vciService.setLocalAuthenticationContext(localAuthenticationContext: localAuthenticationContext)
		return vciService
	}

	/// Register an OpenId4VCI service with a given name and configuration.
	@discardableResult func registerOpenId4VciService(name: String, config: OpenId4VciConfiguration) throws -> OpenId4VciService {
		let uiCulture = eudiWalletConfig.uiCulture
		let vciService = try OpenId4VciService(uiCulture: uiCulture, config: config, networking: self.networkingVci, storage: storage, storageService: storage.storageService, trustConfig: trustConfig, statusNetworking: statusNetworking, transactionLogger: transactionLogger, localAuthenticationContext: localAuthenticationContext)
		OpenId4VCIServiceRegistry.shared.register(name: name, service: vciService)
		return vciService
	}

	/// Get issuer metadata using OpenId4VCI protocol
	/// - Parameter issuerName: The name of the issuer service
	/// - Returns: The issuer metadata
	public func getIssuerMetadata(issuerName: String) async throws -> CredentialIssuerMetadata {
		let vciService = try await resolveVCIService(issuerName: issuerName)
		return try await vciService.getIssuerMetadata()
	}

	/// Issue multiple documents using OpenId4Vci protocol
	///
	/// If ``userAuthenticationRequired`` is true, user authentication is required. The authentication prompt message has localisation key "issue_document"
	/// - Parameters:
	///   - issuerName: The name of the issuer service
	///   - docTypeIdentifiers: Array of document type identifiers (msoMdoc, sdJwt, or configuration identifier)
	///   - credentialOptions: Credential options specifying batch size and credential policy. If nil, defaults are fetched from issuer metadata.
	///   - keyOptions: Key options (secure area name and other options) for the document issuing (optional)
	///   - promptMessage: Prompt message for biometric authentication (optional)
	///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR) (optional)
	/// - Returns: An ``IssuerResponse`` with the issued documents (saved in storage), the decoded issuer registration policy and any WRP registration certificate warnings.
	@available(*, deprecated, message: "Use issueDocuments(issuerName:, configuration:, promptMessage:, additionalAuthorizationParameters:)")
	@discardableResult public func issueDocuments(issuerName: String, docTypeIdentifiers: [DocTypeIdentifier], credentialOptions: CredentialOptions? = nil, keyOptions: KeyOptions? = nil, promptMessage: String? = nil, additionalAuthorizationParameters: [String: String]? = nil) async throws -> IssuerResponse {
		let configuration: [DocumentIssuanceConfiguration] = docTypeIdentifiers.map {
			.init(docTypeIdentifier: $0, credentialOptions: credentialOptions, keyOptions: keyOptions)
		}

		return try await issueDocuments(
			issuerName: issuerName,
			configuration: configuration,
			promptMessage: promptMessage,
			additionalAuthorizationParameters: additionalAuthorizationParameters
		)
	}

	/// Issue multiple documents using OpenId4Vci protocol
	///
	/// If ``userAuthenticationRequired`` is true, user authentication is required. The authentication prompt message has localisation key "issue_document"
	/// - Parameters:
	///   - issuerName: The name of the issuer service
	///   - configuration: Per issuance document configuration defining ``DocTypeIdentifier``, CredentialOptions and KeyOptions
	///   - promptMessage: Prompt message for biometric authentication (optional)
	///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR) (optional)
	/// - Returns: An ``IssuerResponse`` with the issued documents (saved in storage), the decoded issuer registration policy and any WRP registration certificate warnings.
	@discardableResult public func issueDocuments(issuerName: String, configuration: [DocumentIssuanceConfiguration], promptMessage: String? = nil, additionalAuthorizationParameters: [String: String]? = nil) async throws -> IssuerResponse {
		OpenId4VciService.clearIssuerAndAuthorizationMetadataCache()
		localAuthenticationContext = ThreadSafeAuthContext()
		let vciService = try await resolveVCIService(issuerName: issuerName)
		let documents = try await vciService.issueDocumentsWithResults(
			configuration: configuration,
			promptMessage: promptMessage,
			additionalAuthorizationParameters: additionalAuthorizationParameters
		)
		return IssuerResponse(documents: documents.documents, failures: documents.failures, wrpIssuerWarnings: await vciService.wrpIssuerWarnings, wrpIssuerPolicy: await vciService.wrpIssuerPolicy)
	}

	/// Resolve the issuer's WRP registration certificate for a set of credential configuration
	/// identifiers without starting an issuance flow.
	///
	/// Use this method to check whether an issuer is registered for a given set of credential
	/// types before issuing. The returned ``IssuerResponse`` carries the decoded registration
	/// policy and typed ``RegistrationViolation`` entries for any issues found.
	/// - Parameters:
	///   - issuerName: The registered issuer service name or issuer URL.
	///   - credentialConfigurationIds: The credential configuration identifiers to validate.
	/// - Returns: An ``IssuerResponse`` with an empty `documents` array, containing the
	///   decoded ``WrpRegistrationPolicy`` and any registration violations.
	public func resolveIssuerRegistration(issuerName: String, credentialConfigurationIds: [String]) async throws -> IssuerResponse {
		let vciService = try await resolveVCIService(issuerName: issuerName)
		return try await vciService.resolveIssuerRegistration(credentialConfigurationIds: credentialConfigurationIds)
	}

	/// Create a batch of keys and a matching key attestation using the attestation provider configured for the issuer.
	///
	/// - Parameters:
	///   - issuerName: The registered issuer service name or issuer URL.
	///   - id: The identifier used for the generated key batch.
	///   - credentialOptions: Credential options specifying the batch size and credential policy.
	///   - keyOptions: Key options controlling secure area and curve selection.
	///   - nonce: Optional nonce forwarded to the attestation provider.
	/// - Returns: A `BatchCreateKeyResult` containing the generated keys and the attestation JWT for that batch.
	public func createKeyBatchWithAttestation(issuerName: String, id: String, credentialOptions: CredentialOptions, keyOptions: KeyOptions? = nil, nonce: String? = nil) async throws -> BatchCreateKeyResult {
		let vciService = try await resolveVCIService(issuerName: issuerName)
		return try await vciService.createKeyBatchWithAttestation(id: id, credentialOptions: credentialOptions, keyOptions: keyOptions, nonce: nonce)
	}
	#endif

	func getDocumentMetadata(documentId: WalletStorage.Document.ID) async throws -> DocMetadata {
		let status: DocumentStatus =  if storage.docModels.contains(where: { $0.id == documentId }) { .issued } else if storage.deferredDocuments.contains(where: { $0.id == documentId }) { .deferred } else if storage.pendingDocuments.contains(where: { $0.id == documentId }) { .pending } else { .issued }
		guard let docMetadata = try await storage.storageService.loadDocumentMetadata(id: documentId, status: status) else {
			throw WalletError(description: "Document metadata not found for id: \(documentId)", localizationKey: "doc_metadata_not_found", code: .credentialNotFound, context: ["documentId": documentId])
		}
		return docMetadata
	}

	#if openid4vci
	/// Returns the lifetime of the authorization behind a document's refresh token.
	///
	/// Documents issued in a batch get new credentials with the refresh token, so the validity of the credential stored at a
	/// given time says little about the document. The authorization's lifetime does not change on reissuance with refreshed
	/// tokens, so wallets can show it instead.
	/// - Parameter documentId: The document identifier.
	/// - Returns: The lifetime, or `nil` if the document was issued without a refresh token or stored before lifetimes were kept.
	/// - Throws: If document metadata is not found.
	public func getAuthorizationLifetime(documentId: WalletStorage.Document.ID) async throws -> AuthorizationLifetime? {
		try await getDocumentMetadata(documentId: documentId).storedAuthorizationLifetime
	}
	#endif

	/// Returns stored credential options for a previously issued document.
	/// - Parameter documentId: The document identifier.
	/// - Returns: The credential options persisted in document metadata.
	/// - Throws: If document metadata is not found or does not include credential options.
	public func getDocumentCredentialOptions(documentId: WalletStorage.Document.ID) async throws -> CredentialOptions {
		let docMetadata = try await getDocumentMetadata(documentId: documentId)
		guard let credentialOptions = docMetadata.credentialOptions else {
			throw WalletError(description: "Credential options not found for document id: \(documentId)", code: .claimNotFound, context: ["documentId": documentId, "claim": "credentialOptions"])
		}
		return credentialOptions
	}

	#if openid4vci
	/// Reissue an existing document using previously stored issuance metadata and authorization data.
	///
	/// This method retrieves the document's metadata from storage and uses its credential issuer identifier
	/// to resolve the appropriate OpenID4VCI service. If the document's metadata contains persisted authorization
	/// data, it is forwarded to the service to avoid re-authentication when possible.
	/// Background retries for the same document reuse a transaction log identifier.
	///
	/// - Parameters:
	///   - documentId: The unique identifier of the previously issued document to reissue.
	///   - credentialOptions: Credential options specifying batch size and credential policy. If nil, the options from the original issuance metadata are used.
	///   - keyOptions: Key options (secure area name and other options) for the document. If nil, the options from the original issuance metadata are used.
	///   - promptMessage: Prompt message for biometric authentication (optional).
	///   - backgroundOnly: When `true`, reissuance proceeds only if stored authorization data is available (no user interaction). Throws if authorization data is absent. Defaults to `false`.
	///   - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR) (optional)
	/// - Returns: An ``IssuerResponse`` with the reissued document (saved in storage), the decoded issuer registration policy and any WRP registration certificate warnings.
	/// - Throws: An error if the document metadata is not found, if `backgroundOnly` is `true` and no stored authorization data exists, or if reissuance fails.
	@discardableResult public func reissueDocument(
		documentId: WalletStorage.Document.ID,
		credentialOptions: CredentialOptions? = nil,
		keyOptions: KeyOptions? = nil,
		promptMessage: String? = nil,
		backgroundOnly: Bool = false,
		additionalAuthorizationParameters: [String: String]? = nil
	) async throws -> IssuerResponse {
		OpenId4VciService.clearIssuerAndAuthorizationMetadataCache()
		let docMetadata = try await getDocumentMetadata(documentId: documentId)
		let vciService = try await resolveVCIService(issuerName: docMetadata.credentialIssuerIdentifier)
		let authorized: AuthorizedRequest? = docMetadata.authorizedRequestData
			.flatMap { try? JSONDecoder().decode(AuthorizedRequestData.self, from: $0) }
			.map { $0.toAuthorizedRequest() }
		if backgroundOnly && authorized == nil {
			throw WalletError(description: "Background reissuance not possible: no stored authorization data for document \(documentId)", localizationKey: "background_reissue_not_possible", code: .internalError)
		}
		let resolvedCredentialOptions = credentialOptions ?? docMetadata.credentialOptions
		let resolvedKeyOptions = keyOptions ?? docMetadata.keyOptions
		let reissued = try await vciService.reissueDocument(
			documentId: documentId,
			docMetadata: docMetadata,
			authorized: authorized,
			credentialOptions: resolvedCredentialOptions,
			keyOptions: resolvedKeyOptions,
			promptMessage: promptMessage,
			backgroundOnly: backgroundOnly,
			additionalAuthorizationParameters: additionalAuthorizationParameters
		)
		return IssuerResponse(documents: reissued, wrpIssuerWarnings: await vciService.wrpIssuerWarnings, wrpIssuerPolicy: await vciService.wrpIssuerPolicy)
	}

	/// Get default credential options (batch-size and credential policy) for a document type
	///
	/// Queries the issuer's metadata to retrieve recommended credential configuration. The returned `CredentialOptions` contains:
	/// - `batchSize`: Number of credentials to issue in a batch (enables multiple presentations before re-issuance)
	/// - `credentialPolicy`: Either `.oneTimeUse` (credential consumed after presentation) or `.rotateUse` (unlimited presentations)
	/// - Parameters:
	///   - issuerName: The name of the issuer service
	///   - docTypeIdentifier: Document type identifier (msoMdoc, sdJwt, or configuration identifier)
	/// - Returns: Issuer-recommended credential options
	public func getDefaultCredentialOptions(issuerName: String, docTypeIdentifier: DocTypeIdentifier) async throws -> CredentialOptions {
		let vciService = try await resolveVCIService(issuerName: issuerName)
		return try await vciService.getMetadataDefaultCredentialOptions(docTypeIdentifier)
	}

	/// Request a deferred issuance based on a stored deferred document. On success, the deferred document is replaced with the issued document.
	///
	/// If issuance is still pending, the updated deferred document is saved and published.
	/// - Parameters:
	///   - issuerName: The name of the issuer service
	///   - deferredDoc: A stored document with deferred status
	///   - credentialOptions: Credential options specifying batch size and credential policy for the deferred document
	///   - keyOptions: Key options (secure area name and other options) for the document issuing (optional)
	/// - Returns: The issued document in case it was approved in the backend and the deferred data are valid, otherwise the updated deferred document
	@discardableResult public func requestDeferredIssuance(issuerName: String, deferredDoc: WalletStorage.Document, credentialOptions: CredentialOptions, keyOptions: KeyOptions? = nil) async throws -> WalletStorage.Document {
		let vciService = try await resolveVCIService(issuerName: issuerName)
		return try await vciService.requestDeferredIssuance(deferredDoc: deferredDoc, credentialOptions: credentialOptions, keyOptions: keyOptions)
	}

	/// Resume pending issuance. Supports dynamic issuance scenario
	///
	/// The caller does not need to reload documents, storage manager collections are updated.
	/// - Parameters:
	///   - issuerName: The name of the issuer service
	///   - pendingDoc: A temporary document with pending status
	///   - webUrl: The authorization URL returned from the presentation service (for dynamic issuance)
	///   - credentialOptions: Credential options specifying batch size and credential policy for the pending document
	///   - keyOptions: Key options (secure area name and other options) for the document issuing (optional)
	/// - Returns: The issued document in case it was approved in the backend and the pendingDoc data are valid, otherwise a pendingDoc status document
	@discardableResult public func resumePendingIssuance(issuerName: String, pendingDoc: WalletStorage.Document, webUrl: URL?, credentialOptions: CredentialOptions, keyOptions: KeyOptions? = nil) async throws -> WalletStorage.Document {
		let vciService = try await resolveVCIService(issuerName: issuerName)
		return try await vciService.resumePendingIssuance(pendingDoc: pendingDoc, webUrl: webUrl, credentialOptions: credentialOptions, keyOptions: keyOptions)
	}

	// Get fallback service or create new config
	func autoRegisterVciConfiguration(_ urlString: String, _ authFlowRedirectionURI: URL?) async throws -> OpenId4VciService {
		// Todo: validate tot pre-registered isser by a trusted list
		logger.warning("Issuer URL is unregistered", metadata: ["issuer.url": "\(urlString, sensitivity: .sensitive)"])
		let fallbackService = OpenId4VCIServiceRegistry.shared.getAllServices().first
		var config: OpenId4VciConfiguration
		if let fallbackService {
			config = await fallbackService.config.copy(credentialIssuerURL: urlString)
			if let authFlowRedirectionURI {
				config = config.copy(authFlowRedirectionURI: authFlowRedirectionURI)
			}
		} else {
			throw WalletError(description: "VCI configuration not provided for url \(urlString)", code: .missingVciConfiguration)
		}
		let vciService = try registerOpenId4VciService(name: urlString, config: config)
		return vciService
	}

	private func resolveCredentialOffer(offerUri: String, policy: IssuerMetadataPolicy) async throws -> CredentialOffer {
		if let offer = OpenId4VciService.credentialOffer(for: offerUri) { return offer }
		let fetcher = Fetcher<CredentialOfferRequestObject>(session: networkingVci)
		let metadataResolver = OpenId4VciService.makeMetadataResolver(networkingVci)
		let oidcFetcher = Fetcher<OIDCProviderMetadata>(session: networkingVci)
		let oauthFetcher = Fetcher<AuthorizationServerMetadata>(session: networkingVci)
		let authorizationResolver = AuthorizationServerMetadataResolver(oidcFetcher: oidcFetcher, oauthFetcher: oauthFetcher)
		let resolver = CredentialOfferRequestResolver(fetcher: fetcher, credentialIssuerMetadataResolver: metadataResolver, authorizationServerMetadataResolver: authorizationResolver)
		let result = await resolver.resolve(source: try CredentialOfferRequest(urlString: offerUri), policy: policy)
		switch result {
		case .success(let offer):
			OpenId4VciService.cacheCredentialOffer(offer, for: offerUri)
			return offer
		case .failure(let error):
			let recoverySource = try CredentialOfferRequest(urlString: offerUri)
			let recoveredError = await recoverySource.recoverMetadataError(from: error, policy: policy, fetcher: fetcher, metadataResolver: metadataResolver)
			let issuer = EudiWallet.extractCredentialIssuerURL(from: offerUri) ?? "server"
			throw WalletError(description: "Credential offer from \(issuer) cannot be trusted.", code: .offerResolutionFailed, innerError: recoveredError)
		}
	}

	/// Resolve OpenID4VCI offer URL document types. Resolved offer metadata are cached
	/// When resolving an offer, defaultKeyOptions are now included
	/// - Parameters:
	///   - uriOffer: url with offer
	/// - Returns: Offered issue information model
	public func resolveOfferUrlDocTypes(offerUri: String, authFlowRedirectionURI: URL?) async throws -> OfferedIssuanceModel {
		OpenId4VciService.clearIssuerAndAuthorizationMetadataCache()
		localAuthenticationContext = ThreadSafeAuthContext()
		let vciServiceFromOfferUri = await resolveVCIServiceFromOfferUri(offerUri)
		let policy: IssuerMetadataPolicy = if let vciServiceFromOfferUri { await vciServiceFromOfferUri.config.issuerMetadataPolicy } else { trustConfig.issuerMetadataPolicy }
		let offer = try await resolveCredentialOffer(offerUri: offerUri, policy: policy)
		let credentialIssuerIdentifier = offer.credentialIssuerIdentifier
		let urlString = credentialIssuerIdentifier.url.absoluteString
		// CHECK: Must be pre-registered in registry
		let vciService: OpenId4VciService = if let registeredService = await OpenId4VCIServiceRegistry.shared.getByIssuerURL(issuerURL: urlString) {
			registeredService
		} else { try await autoRegisterVciConfiguration(urlString, authFlowRedirectionURI) }
		return try await vciService.resolveOfferDocTypes(offerUri: offerUri, offer: offer)
	}

	/// Issue documents by offer URI.
	/// - Parameters:
	///   - offerUri: url with offer
	///   - docTypes: offered doc models available to be issued. Contains key options (secure are name and other options)
	///   - txCodeValue: Transaction code given to user (if available)
	///   - promptMessage: prompt message for biometric authentication (optional)
	///  - configuration: Optional OpenId4VciConfiguration to override the default one for this issuance
	///  - additionalAuthorizationParameters: custom OAuth/OpenID authorization request parameters to be included in the Authorization Request or Pushed Authorization Request (PAR) (optional)
	/// - Returns: An ``IssuerResponse`` with the issued documents (saved in storage), the decoded issuer registration policy and any WRP registration certificate warnings.
	public func issueDocumentsByOfferUrl(offerUri: String, docTypes: [OfferedDocModel], txCodeValue: String? = nil, promptMessage: String? = nil, configuration: OpenId4VciConfiguration? = nil, additionalAuthorizationParameters: [String: String]? = nil) async throws -> IssuerResponse {
		let issuerMetadataPolicy = configuration?.issuerMetadataPolicy ?? trustConfig.issuerMetadataPolicy
		let offer = try await resolveCredentialOffer(offerUri: offerUri, policy: issuerMetadataPolicy)
		let urlString = offer.credentialIssuerIdentifier.url.absoluteString
		let vciService = try await resolveVCIService(issuerName: urlString)
		if let configuration {	await vciService.setConfiguration(configuration) }
		let documents = try await vciService.issueDocumentsByOfferUrl(
			offerUri: offerUri,
			docTypes: docTypes,
			authorized: nil,
			documentId: nil,
			txCodeValue: txCodeValue,
			promptMessage: promptMessage,
			additionalAuthorizationParameters: additionalAuthorizationParameters
		)
		let issuerResponse = IssuerResponse(documents: documents.documents, failures: documents.failures, wrpIssuerWarnings: await vciService.wrpIssuerWarnings, wrpIssuerPolicy: await vciService.wrpIssuerPolicy)
		return issuerResponse
	}
	#endif

	/// Begin issuing a document by generating an issue request
	///
	/// - Parameters:
	///   - id: Document identifier
	///   - credentialOptions: Credential options specifying batch size and credential policy
	///   - keyOptions: Key options (secure area name and other options) for the document issuing (optional)
	///   - bDeferred: Whether this is for deferred issuance (default: false)
	/// - Returns: An issue request object that can be used to complete the issuance process
	public func beginIssueDocument(id: String, credentialOptions: CredentialOptions, keyOptions: KeyOptions?, bDeferred: Bool = false) async throws -> IssueRequest {
		let request = try IssueRequest(id: id, credentialOptions: credentialOptions, keyOptions: keyOptions)
		return request
	}

	/// End issuing by saving the issuing document (and its private key) in storage
	/// - Parameter issued: The issued document
	public func endIssueDocument(_ issued: WalletStorage.Document, batch: [WalletStorage.Document]?) async throws {
		try await storage.storageService.saveDocument(issued, batch: batch, allowOverwrite: true)
	}

	/// Load documents with a specific status from storage
	///
	/// Calls ``storage`` loadDocuments
	/// - Returns: An array of ``WalletStorage.Document`` objects
	/// - Parameter status: Status of documents to load
	@discardableResult public func loadDocuments(status: WalletStorage.DocumentStatus) async throws -> [WalletStorage.Document]? {
		return try await storage.loadDocuments(status: status, uiCulture: eudiWalletConfig.uiCulture)
	}

	/// Load all documents from storage
	///
	/// Calls ``storage`` loadDocuments
	/// - Returns: An array of ``WalletStorage.Document`` objects
	/// - Parameter status: Status of documents to load
	@discardableResult public func loadAllDocuments() async throws -> [WalletStorage.Document]? {
		var res: [WalletStorage.Document]?
		for status in WalletStorage.DocumentStatus.allCases {
			if let docs = (try await loadDocuments(status: status)) {
				res = (res ?? []) + docs
			}
		}
		return res
	}

	/// Load a document with a specific status from storage
	///
	/// Calls ``storage`` loadDocuments
	/// - Returns: A `WalletStorage.Document` object
	/// - Parameter status: Status of document to load
	@discardableResult public func loadDocument(id: String, status: WalletStorage.DocumentStatus) async throws -> WalletStorage.Document? {
		return try await storage.loadDocument(id: id, uiCulture: eudiWalletConfig.uiCulture, status: status)
	}

	/// Delete documents with a specified status from storage
	///
	/// Calls ``storage`` deleteDocuments
	/// - Parameter status: Status of documents to delete
	public func deleteDocuments(status: WalletStorage.DocumentStatus) async throws  {
		let docInfos = getDocumentInfos(for: status)
		for info in docInfos { await logDeletionTransaction(info: info, status: .notCompleted) }
		do {
			try await storage.deleteDocuments(status: status)
			for info in docInfos { await logDeletionTransaction(info: info, status: .completed) }
		} catch {
			for info in docInfos { await logDeletionTransaction(info: info, status: .notCompleted, errorMessage: error.localizedDescription) }
			throw error
		}
	}

	/// Delete all documents
	public func deleteAllDocuments() async throws {
		for status in WalletStorage.DocumentStatus.allCases {
			try await deleteDocuments(status: status)
		}
	}

	/// Delete document by id

	/// Deletes a document with the specified ID and status.
	/// - Parameters:
	///   - id: The unique identifier of the document to be deleted.
	///   - status: The current status of the document.
	///
	/// - Throws: An error if the document could not be deleted.
	public func deleteDocument(id: String, status: DocumentStatus) async throws {
		let info = getDocumentInfos(for: status).first(where: { $0.id == id })
		await logDeletionTransaction(info: info, status: .notCompleted)
		do {
			try await storage.deleteDocument(id: id, status: status)
			await logDeletionTransaction(info: info, status: .completed)
		} catch {
			await logDeletionTransaction(info: info, status: .notCompleted, errorMessage: error.localizedDescription)
			throw error
		}
	}

	private struct DocumentInfo {
		let id: String
		let docType: String?
		let issuerName: String?
		let issuerIdentifier: String?
		let transactionIdentifier = UUID().uuidString
		let time = Date()
	}

	private func getDocumentInfos(for status: DocumentStatus) -> [DocumentInfo] {
		switch status {
		case .issued:
			return storage.docModels.map {
				let issuerName = $0.issuerDisplay?.getName(eudiWalletConfig.uiCulture)
				return DocumentInfo(id: $0.id, docType: $0.docType, issuerName: issuerName, issuerIdentifier: $0.credentialIssuerIdentifier)
			}
		case .pending:
			// A pending document is not a credential yet, so removing it is not a deletion transaction.
			return []
		case .deferred:
			return storage.deferredDocuments.map(documentInfo)
		}
	}

	private func documentInfo(_ document: WalletStorage.Document) -> DocumentInfo {
		let metadata = DocMetadata(from: document.metadata)
		return DocumentInfo(
			id: document.id,
			docType: document.docType,
			issuerName: metadata?.getIssuerDisplayName(eudiWalletConfig.uiCulture),
			issuerIdentifier: metadata?.credentialIssuerIdentifier)
	}

	private func logDeletionTransaction(info: DocumentInfo?, status: TransactionResult, errorMessage: String? = nil) async {
		// TODO: Should we log the deletion event even if the document info is not found?
		guard let transactionLogger, let info else { return }
		let issuer = TransactionLogUtils.credentialIssuer(name: info.issuerName, identifier: info.issuerIdentifier)
		let transactionLog = TransactionEntry.credentialDeletion(.init(
			transactionIdentifier: info.transactionIdentifier, time: info.time,
			transactionResult: status, reasonOfNoncompletion: errorMessage,
			credentialIdentifier: info.docType ?? info.id,
			credentialIssuerIdentifier: issuer.identifier,
			credentialIssuerName: issuer.name))
		do {
			try await transactionLogger.log(transaction: transactionLog)
		} catch {
			logger.error("Failed to log deletion transaction", metadata: ["error": "\(String(describing: error), sensitivity: .sensitive)"])
		}
	}

	/// Get a document's remaining credentials, available for presentation count
	///
	/// - Parameters:
	///   - id: The unique identifier of the document to check usage counts for
	/// - Returns: A `CredentialsUsageCounts` object containing total and remaining presentation counts  if the document uses a one-time use policy, or `nil` if the document uses a rotate-use          policy (unlimited presentations)
	@available(*, deprecated, message: "Use credentialsUsageCount property of the DocClaimDecodable model instead")
	public func getCredentialsUsageCount(id: String) async throws -> CredentialsUsageCounts? {
		let uc = try await storage.getCredentialsUsageCount(id: id)
		await storage.setUsageCount(uc, id: id)
		return uc
	}

	/// Refresh usage counters for all loaded issued documents.
	///
	/// This method updates the usage counters in `storage.docModels` based on the secure area key batch state.
	/// This is typically used to synchronize the wallet's cached counter values with the actual state on the device.
	/// If a counter value changes, the corresponding document model publishes the change, allowing SwiftUI views
	/// to automatically update.
	///
	/// Use this method when your app returns to the foreground to ensure that any presentations that occurred
	/// in other apps are reflected in the wallet's document counters.
	///
	/// - Throws: An error if the refresh operation fails.
	///
	/// ```swift
	/// .onReceive(NotificationCenter.default.publisher(for: UIApplication.willEnterForegroundNotification)) { _ in
	///     Task { try? await wallet.refreshUsageCounters() }
	/// }
	/// ```
	public func refreshUsageCounters() async throws {
		try await storage.refreshUsageCounters()
	}

	/// Prepare Service Data Parameters
	/// - Parameters:
	///   - docType: docType of documents to present (optional)
	/// - Returns: An ``InitializeTransferData`` instance that can be used to initialize a presentation service
	public func prepareServiceDataParameters(format: DocDataFormat? = nil) async throws -> (InitializeTransferData, [WalletStorage.Document]) {
		let (parameters, docs, _) = try await prepareServiceDataParameters(format: format, keepsDocumentNeedingRenewal: nil)
		return (parameters, docs)
	}

	func prepareServiceDataParameters(format: DocDataFormat?, keepsDocumentNeedingRenewal: (@Sendable (WalletStorage.Document) async -> Bool)?) async throws -> (InitializeTransferData, [WalletStorage.Document], Set<WalletStorage.Document.ID>) {
		var parameters: InitializeTransferData
		guard var docs = try await storage.storageService.loadDocuments(status: .issued), docs.count > 0 else {
			// TODO: localizationKey is kept for backward compatibility — clients can migrate to use `code` instead
			throw WalletError(description: PresentationSession.notAvailableStr, localizationKey: "request_data_no_document", code: .noDocumentsAvailable)
		}
		let loadedIDs = await MainActor.run { Set(self.storage.docModels.map(\.id)) }
		if loadedIDs != Set(docs.map(\.id)) {
			await storage.loadDocumentModels(docs, status: .issued, uiCulture: eudiWalletConfig.uiCulture)
		}
		if let format { docs = docs.filter { $0.docDataFormat == format } }
		let idsToDocData = docs.compactMap { $0.getDataForTransfer() }
		var docKeyInfos = Dictionary(uniqueKeysWithValues: idsToDocData.map(\.docKeyInfo))
		var docData = Dictionary(uniqueKeysWithValues: idsToDocData.map(\.doc))
		var documentKeyIndexes = docData.mapValues { _ in 0 }
		var idsNeedingRenewal = Set<WalletStorage.Document.ID>()
		// A kept document has its stored data for matching and no key index, so it is never signed with.
		func keep(_ doc: WalletStorage.Document) async -> Bool {
			guard let keepsDocumentNeedingRenewal, await keepsDocumentNeedingRenewal(doc) else { return false }
			idsNeedingRenewal.insert(doc.id)
			documentKeyIndexes[doc.id] = nil
			return true
		}
		for doc0 in docs {
			// find the credential to use based on usage counts and policy
			guard let dkid = docKeyInfos[doc0.id], let dki = DocKeyInfo(from: dkid) else { docKeyInfos[doc0.id] = nil; continue }
			let kbi = try await SecureAreaRegistry.shared.get(name: dki.secureAreaName).getKeyBatchInfo(id: doc0.id)
			// Read the stored document: a model has no expiry once its credentials are used up.
			guard let validUntil = StorageManager.validUntil(doc: doc0) else { docKeyInfos[doc0.id] = nil; continue }
			guard validUntil >= .now else {
				if await !keep(doc0) { docKeyInfos[doc0.id] = nil }
				continue
			}
			guard kbi.batchSize > 1 else {
				// if the batch size is 1, we need to check the credential policy and usage count
				guard let usedCount = kbi.usedCounts.first, kbi.credentialPolicy != .oneTimeUse || usedCount == 0 else {
					if await !keep(doc0) { docKeyInfos[doc0.id] = nil }
					continue
				}
				// if the batch size is 1 and the credential policy allows usage, we can continue to use the single credential
				continue
			}
			// select the appropriate credential and key index.
			let doc = try await storage.storageService.loadDocument(id: doc0.id, status: .issued)
			if doc == nil, await keep(doc0) { continue }
			docData[doc0.id] = doc?.data
			documentKeyIndexes[doc0.id] = doc?.keyIndex
		}
		docData = docData.filter { docKeyInfos[$0.key] != nil }
		guard idsToDocData.count > 0 else {
			// TODO: localizationKey is kept for backward compatibility — clients can migrate to use `code` instead
			throw WalletError(description: PresentationSession.notAvailableStr, localizationKey: "request_data_no_document", code: .noDocumentsAvailable)
		}
		let docMetadata = Dictionary(uniqueKeysWithValues: idsToDocData.map(\.metadata))
		// A dropped document must not match a query either.
		let idsToDocTypes = Dictionary(uniqueKeysWithValues: docs.filter { docData[$0.id] != nil }.map { ($0.id, $0.docType) })
		let docDisplayNames = Dictionary(uniqueKeysWithValues: docs.map { ($0.id, $0.getClaimDisplayNames(eudiWalletConfig.uiCulture)) })
		let jwtHashingAlgs = Dictionary(uniqueKeysWithValues: docs.map { ($0.id, SdJwtUtils.getHashingAlgorithm(doc: $0))}).compactMapValues { $0 }
		let dataFormats = Dictionary(uniqueKeysWithValues: idsToDocData.map(\.fmt))
		let deviceAuthMethod = eudiWalletConfig.deviceAuthMethod.rawValue
		parameters = InitializeTransferData(dataFormats: dataFormats, documentData: docData, documentKeyIndexes: documentKeyIndexes, docMetadata: docMetadata, docDisplayNames: docDisplayNames, docKeyInfos: docKeyInfos, trustValidator: trustConfig.accessTrustManager, deviceAuthMethod: deviceAuthMethod, idsToDocTypes: idsToDocTypes, hashingAlgs: jwtHashingAlgs, bleTransferMode: bleTransferMode, zkSystemRepository: zkSystemRepository)
		return (parameters, docs.filter { docData[$0.id] != nil }, idsNeedingRenewal)
	}

	/// Begin attestation presentation to a verifier
	/// - Parameters:
	///   - flow: Presentation ``FlowType`` instance
	///   - docType: DocType of documents to present (optional)
	/// - Returns: A presentation session instance,
	public func beginPresentation(flow: FlowType, sessionTransactionLogger: (any TransactionLogger)? = nil) async -> PresentationSession {
		do {
			localAuthenticationContext = ThreadSafeAuthContext()
			#if openid4vp
			let keepsNeedingRenewal: (@Sendable (WalletStorage.Document) async -> Bool)? = if case .openid4vp = flow { keepsDocumentNeedingRenewal } else { nil }
			#else
			let keepsNeedingRenewal: (@Sendable (WalletStorage.Document) async -> Bool)? = nil
			#endif
			let (parameters, documents, idsNeedingRenewal) = try await prepareServiceDataParameters(format: flow == .ble ? .cbor : nil, keepsDocumentNeedingRenewal: keepsNeedingRenewal)
			let docIdToPresentInfo = try await storage.getDocIdsToPresentInfo(documents: documents, includingIds: idsNeedingRenewal, uiCulture: eudiWalletConfig.uiCulture)
			let mergedTransactionLogger = sessionTransactionLogger ?? transactionLogger
			let storageService = storage.storageService
			switch flow {
			case .ble:
				let bleSvc = try await BlePresentationService(parameters: parameters, authenticationContext: localAuthenticationContext, transportFactory: bleTransportFactory, wrpRegistrationValidator: wrpRegistrationValidator, deviceAlgorithm: eudiWalletConfig.deviceAlgorithm, readerPolicy: trustConfig.readerTrustPolicy)
				return PresentationSession(presentationService: bleSvc, storageManager: storage, storageService: storageService, docIdToPresentInfo: docIdToPresentInfo, documentKeyIndexes: parameters.documentKeyIndexes, userAuthenticationRequired: eudiWalletConfig.userAuthenticationRequired, localAuthenticationContext: localAuthenticationContext, transactionLogger: mergedTransactionLogger)
			#if openid4vp
			case .openid4vp(let qrCode):
				let docTypeDisplayNames: [String: String] = Dictionary(documents.compactMap { doc in
					guard let displayName = docIdToPresentInfo[doc.id]?.displayName else { return nil }
					return (doc.docType, displayName)
				}, uniquingKeysWith: { first, _ in first })
				let openIdSvc = try await OpenId4VpService(
					parameters: parameters, qrCode: qrCode, openID4VpConfig: self.openID4VpConfig, networking: networkingVp,
					trustConfig: trustConfig, wrpRegistrationValidator: wrpRegistrationValidator, docTypeDisplayNames: docTypeDisplayNames, deviceAlgorithm: eudiWalletConfig.deviceAlgorithm
				)
				openIdSvc.documentIdsNeedingRenewal = idsNeedingRenewal
				let session = PresentationSession(presentationService: openIdSvc, storageManager: storage, storageService: storageService, docIdToPresentInfo: docIdToPresentInfo, documentKeyIndexes: parameters.documentKeyIndexes, userAuthenticationRequired: eudiWalletConfig.userAuthenticationRequired, localAuthenticationContext: localAuthenticationContext, transactionLogger: mergedTransactionLogger)
				session.documentIdsNeedingRenewal = idsNeedingRenewal
				return session
			#endif
			default:
				let fallbackError = WalletError(description: "Use beginPresentation(service:)", code: .internalError)
				let faultService = FaultPresentationService(error: fallbackError)
				return PresentationSession(presentationService: faultService, storageManager: storage, storageService: storageService, docIdToPresentInfo: docIdToPresentInfo, documentKeyIndexes: parameters.documentKeyIndexes, userAuthenticationRequired: false, localAuthenticationContext: localAuthenticationContext, transactionLogger: mergedTransactionLogger)
			}
		} catch {
			let faultService = FaultPresentationService(error: error)
			let mergedTransactionLogger = sessionTransactionLogger ?? transactionLogger
			return PresentationSession(presentationService: faultService, storageManager: storage, storageService: storage.storageService, docIdToPresentInfo: [:], documentKeyIndexes: [:], userAuthenticationRequired: false, localAuthenticationContext: localAuthenticationContext, transactionLogger: mergedTransactionLogger)
		}
	}

	#if openid4vp
	/// Match the session's request again after documents in ``PresentationSession/documentIdsNeedingRenewal`` were renewed, without fetching it again.
	///
	/// ``PresentationSession/disclosedDocumentSets`` is rebuilt for the renewed documents, with every claim selected.
	/// Until this succeeds, the user can only decline: earlier matches are cleared first.
	/// - Throws: An error if no document needed renewal, if the request was already answered, or if the documents no longer satisfy it. The user can still decline in the last case.
	public func continuePresentation(_ session: PresentationSession) async throws -> [UserRequestInfo] {
		guard let service = session.presentationService as? OpenId4VpService else {
			throw WalletError(description: "Only an OpenID4VP presentation can continue after renewal", code: .internalError)
		}
		guard session.storageManager === storage else {
			throw WalletError(description: "The presentation belongs to another wallet", code: .internalError)
		}
		guard !session.documentIdsNeedingRenewal.isEmpty else {
			throw WalletError(description: "No document of the presentation needed renewal", code: .internalError)
		}
		try session.beginOperation()
		defer { session.endOperation() }
		try service.clearMatches()
		let (parameters, documents, idsNeedingRenewal) = try await prepareServiceDataParameters(format: nil, keepsDocumentNeedingRenewal: keepsDocumentNeedingRenewal)
		let docIdToPresentInfo = try await storage.getDocIdsToPresentInfo(documents: documents, includingIds: idsNeedingRenewal, uiCulture: eudiWalletConfig.uiCulture)
		let requests = try await service.matchRequestAgain(with: parameters, documentIdsNeedingRenewal: idsNeedingRenewal)
		session.docIdToPresentInfo = docIdToPresentInfo
		session.documentKeyIndexes = parameters.documentKeyIndexes
		do {
			try await session.decodeRequest(requests)
		} catch {
			try? service.clearMatches()
			throw error
		}
		session.documentIdsNeedingRenewal = idsNeedingRenewal
		return requests
	}
	#endif

	/// Begin attestation presentation to a verifier
	/// - Parameters:
	///   - service: An instance conforming to the ``PresentationService`` protocol that will
	///    be used to handle the presentation.
	///   - docType: DocType of documents to present (optional)
	/// - Returns: A `PresentationSession` instance,
	public func beginPresentation(service: any PresentationService, sessionTransactionLogger: TransactionLogger?) async -> PresentationSession {
		do {
			let (parameters, documents) = try await prepareServiceDataParameters()
			let docIdToPresentInfo = try await storage.getDocIdsToPresentInfo(documents: documents)
			let mergedTransactionLogger = sessionTransactionLogger ?? self.transactionLogger
			return PresentationSession(presentationService: service, storageManager: storage, storageService: storage.storageService, docIdToPresentInfo: docIdToPresentInfo, documentKeyIndexes: parameters.documentKeyIndexes, userAuthenticationRequired: eudiWalletConfig.userAuthenticationRequired, localAuthenticationContext: localAuthenticationContext, transactionLogger: mergedTransactionLogger)
		} catch {
			let faultService = FaultPresentationService(error: error)
			let mergedTransactionLogger = sessionTransactionLogger ?? transactionLogger
			return PresentationSession(presentationService: faultService, storageManager: storage, storageService: storage.storageService, docIdToPresentInfo: [:], documentKeyIndexes: [:], userAuthenticationRequired: false, localAuthenticationContext: localAuthenticationContext, transactionLogger: mergedTransactionLogger)
		}
	}

	/// Perform an action after user authorization via TouchID/FaceID/Passcode
	/// - Parameters:
	///   - dismiss: Action to perform if the user cancels authorization
	///   - action: Action to perform after user authorization
	public nonisolated static func authorizedAction<T>(action: sending () async throws -> T, disabled: Bool, dismiss: () -> Void, localizedReason: String, authenticationContext: ThreadSafeAuthContext) async throws -> T? {
		return try await authorizedAction(isFallBack: false, action: action, disabled: disabled, dismiss: dismiss, localizedReason: localizedReason, authenticationContext: authenticationContext)
	}

	/// Get document status. Pass the owning mdoc docType or SD-JWT vct to select its status trust context.
	/// With ETSI trust, a missing or unmapped type fails under the default `.enforce` status policy.
	public func getDocumentStatus(for statusList: StatusList, docType: String? = nil) async throws -> CredentialStatus {
		let actor = DocumentStatusService(statusList: statusList, trustConfig: trustConfig, cache: statusTokenCache, owner: docType.map { .credential(docType: $0) }, networkingService: statusNetworking)
		let status = try await actor.getStatus()
		return status
	}

	/// Executes an authorized action with optional fallback and dismissal handling.
	/// The action is performed after successful biometric authentication (TouchID or FaceID).
	///
	/// - Parameters:
	///   - isFallBack: A Boolean value indicating whether the action is a fallback after failed biometric authentication
	///  (ask for pin code). Default is `false`.
	///   - action: An asynchronous closure that performs the action and returns a result of type `T`.
	///   - disabled: A Boolean value indicating whether the action is disabled.
	///   - dismiss: A closure that handles the dismissal of the action.
	///   - localizedReason: A localized string providing the reason for the authorization request.
	///
	/// - Returns: An optional result of type `T` if the action is successful, otherwise `nil`.
	///
	/// - Throws: An error if the action fails.
	static nonisolated func authorizedAction<T>(isFallBack: Bool = false, action: sending () async throws -> T, disabled: Bool, dismiss: () -> Void, localizedReason: String, authenticationContext: ThreadSafeAuthContext) async throws -> T? {
		guard !disabled else {
			return try await action()
		}
		var error: NSError?
		let policy: LAPolicy = .deviceOwnerAuthentication
		if authenticationContext.canEvaluatePolicy(policy, error: &error) {
			do {
				let success = try await authenticationContext.evaluatePolicy(policy, localizedReason: localizedReason)
				#if os(iOS)
				if success, let scene = await UIApplication.shared.connectedScenes.first {
					let activateState = await scene.activationState
					if activateState != .foregroundActive {
					  // Delay the task by 1 second if not foreground
						try await Task.sleep(nanoseconds: 1_000_000_000)
					}
					return try await action()
				}
				else { dismiss(); }
				#else
				if success { return try await action() }
				#endif
			} catch let laError as LAError {
				if !isFallBack, laError.code == .userFallback {
					return try await authorizedAction(isFallBack: true, action: action, disabled: disabled, dismiss: dismiss, localizedReason: localizedReason, authenticationContext: authenticationContext)
				} else {
					dismiss()
					return nil
				}
			}
		} else if let error {
			throw WalletError(description: error.localizedDescription, code: .internalError)
		}
		return nil
	}
}
