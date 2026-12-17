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
import Testing
@testable import EudiWalletKit
import Foundation
import OpenID4VCI
import MdocDataModel18013
import WalletStorage
import MdocSecurity18013
import SwiftyJSON
import SwiftCBOR
import X509
@preconcurrency import JOSESwift
import JSONWebAlgorithms

struct IssuanceNotificationTests {

	private func makeVciService(
		storageService: any DataStorageService = TestDataStorageService(),
		issuerURL: String = "https://dev.issuer.eudiw.dev",
		trustConfiguration: TrustConfiguration? = nil
	) throws -> OpenId4VciService {
		let networking = TestNetworking(metadata: try makeSdJwtIssuerMetadata(forResource: "sjwt-pid-python", issuerURL: issuerURL))
		let storage = StorageManager(storageService: storageService)
		let client = TestWalletProviderClient()
		let popKeyOptions: KeyOptions? = KeyOptions(secureAreaName: SecureEnclaveSecureArea.name, accessControl: .none)
		let keyAttestConfig = KeyAttestationConfiguration(walletAttestationsProvider: client, popKeyOptions: popKeyOptions)
		let config = OpenId4VciConfiguration(
			credentialIssuerURL: issuerURL,
			keyAttestationsConfig: keyAttestConfig, parUsage: .required(authorizationCodeDPoPBinding: true),
			requireDpop: true
		)
		#if canImport(EudiEtsi1196x2)
		let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource, defaultPolicy: .warning)
		#else
		let trustConfig = TrustConfiguration(rootIaca: [], defaultPolicy: .warning)
		#endif
		return try OpenId4VciService(
			uiCulture: nil,
			config: config,
			networking: networking,
			storage: storage,
			storageService: storageService,
			trustConfig: trustConfiguration ?? trustConfig,
			localAuthenticationContext: ThreadSafeAuthContext()
		)
	}

	private func makeIssuedDocument() throws -> (data: Data, publicKey: Data) {
		let raw = Data(name: "sjwt-pid-python", ext: "txt", from: Bundle.module)!
		guard let serialized = String(data: raw, encoding: .utf8) else {
			throw NSError(domain: "TestFixture", code: 1, userInfo: [NSLocalizedDescriptionKey: "Cannot decode sjwt-pid-python.txt"])
		}
		let (_, payload, _) = SdJwtUtils.extractJWTParts(serialized)
		guard let payloadData = Data(base64URLEncoded: payload),
			  let payloadJson = try? JSON(data: payloadData) else {
			throw NSError(domain: "TestFixture", code: 2, userInfo: [NSLocalizedDescriptionKey: "Cannot decode SD-JWT payload"])
		}
		let jwk = payloadJson["cnf"]["jwk"]
		guard let crvName = jwk["crv"].string else {
			throw NSError(domain: "TestFixture", code: 3, userInfo: [NSLocalizedDescriptionKey: "Missing crv"])
		}
		guard let crv = MdocDataModel18013.CoseEcCurve(crvName: crvName) else {
			throw NSError(domain: "TestFixture", code: 4, userInfo: [NSLocalizedDescriptionKey: "Unknown curve: \(crvName)"])
		}
		guard let xStr = jwk["x"].string, let yStr = jwk["y"].string,
			  let x = Data(base64URLEncoded: xStr), let y = Data(base64URLEncoded: yStr) else {
			throw NSError(domain: "TestFixture", code: 5, userInfo: [NSLocalizedDescriptionKey: "Missing x/y coordinates"])
		}
		let coseKey = CoseKey(x: [UInt8](x), y: [UInt8](y), crv: crv)
		return (raw, Data(coseKey.encode(options: CBOROptions())))
	}

	private func makeCredentialConfiguration(docType: String? = nil, vct: String? = "urn:eudi:pid:1", format: DocDataFormat = .sdjwt) throws -> CredentialConfiguration {
		CredentialConfiguration(
			configurationIdentifier: try CredentialConfigurationIdentifier(value: "eu.europa.ec.eudi.pid.1"),
			credentialIssuerIdentifier: "https://dev.issuer.eudiw.dev",
			docType: docType,
			vct: vct,
			supportsAttestationProofType: true,
			supportsJwtProofTypeWithAttestation: true,
			supportsPlainJwtProof: false,
			credentialSigningAlgValuesSupported: ["ES256"],
			dpopSigningAlgValuesSupported: nil,
			clientAttestationPopSigningAlgValuesSupported: nil,
			issuerDisplay: [],
			display: [],
			claims: [],
			format: format,
			defaultCredentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1)
		)
	}

	private func makeAuthorizedRequest() throws -> AuthorizedRequest {
		AuthorizedRequest(
			accessToken: try IssuanceAccessToken(accessToken: "test-token", tokenType: .bearer),
			refreshToken: nil,
			credentialIdentifiers: nil,
			timeStamp: 0,
			dPopNonce: nil,
			grantType: nil
		)
	}

	private func makeIssuanceOutcome(notificationId: String?, vct: String = "urn:eudi:pid:1") throws -> (IssuanceOutcome, IssueRequest) {
		SecureAreaRegistry.shared.register(secureArea: SoftwareSecureArea.create(storage: InMemorySecureKeyStorage()))
		let (docData, pubKeyData) = try makeIssuedDocument()
		let outcome = IssuanceOutcome.issued(
			[(data: docData, publicKey: pubKeyData)],
			try makeCredentialConfiguration(vct: vct),
			try makeAuthorizedRequest(),
			notificationId: notificationId
		)
		let issueReq = try IssueRequest(
			id: UUID().uuidString,
			credentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1)
		)
		return (outcome, issueReq)
	}

	private func awaitNotification(from spy: SpyIssuer, timeout seconds: Double = 2) async throws -> NotificationObject {
		let signal = spy.signal
		return try await withThrowingTaskGroup(of: NotificationObject.self) { group in
			group.addTask { await signal.wait() }
			group.addTask {
				try await Task.sleep(for: .seconds(seconds))
				throw CancellationError()
			}
			let result = try await group.next()!
			group.cancelAll()
			return result
		}
	}

	private func makeSdJwtIssuerMetadata(forResource resourceName: String, issuerURL: String) throws -> Data {
		guard let raw = Data(name: resourceName, ext: "txt", from: Bundle.module),
			  let serialized = String(data: raw, encoding: .utf8) else {
			throw NSError(domain: "TestFixture", code: 6, userInfo: [NSLocalizedDescriptionKey: "Cannot load \(resourceName).txt"])
		}
		let (header, _, _) = SdJwtUtils.extractJWTParts(serialized)
		guard let headerData = Data(base64URLEncoded: header),
			  let headerJson = try? JSON(data: headerData),
			  let certificateBase64 = headerJson["x5c"].array?.first?.string,
			  let certificateData = Data(base64Encoded: certificateBase64) else {
			throw NSError(domain: "TestFixture", code: 7, userInfo: [NSLocalizedDescriptionKey: "Cannot extract x5c from \(resourceName)"])
		}
		let keyData = Data(try X509.Certificate(derEncoded: [UInt8](certificateData)).publicKey.subjectPublicKeyInfoBytes)
		let metadata: [String: Any] = [
			"issuer": issuerURL,
			"jwks": ["keys": [["use": "sig", "kty": "EC", "crv": "P-256", "x": keyData.base64EncodedString(), "y": ""]]]
		]
		return try JSONSerialization.data(withJSONObject: metadata)
	}

	@Test("Maps unavailable mdoc trust evaluation and preserves all validation errors", arguments: [false, true])
	func mapsUnavailableMdocTrustEvaluation(includeOtherTrustFailure: Bool) throws {
		let unavailable = MsoValidationError.issuerTrustFailed("Certificate chain validation could not be evaluated")
		let validity = MsoValidationError.validityInfo("The MSO is not yet valid")
		var errors = [validity, unavailable]
		if includeOtherTrustFailure { errors.append(.issuerTrustFailed("The issuer certificate chain is not trusted")) }
		let original = MsoValidationError.multipleErrors(errors)

		let mapped = OpenId4VciService.mapMdocValidationError(original)
		if includeOtherTrustFailure {
			#expect((mapped as? MsoValidationError)?.errorDescription == original.errorDescription)
		} else {
			let walletError = try #require(mapped as? WalletError)
			#expect(walletError.code == .trustEvaluationUnavailable)
			#expect((walletError.innerError as? MsoValidationError)?.errorDescription == original.errorDescription)
		}
	}

	#if canImport(EudiEtsi1196x2)
	@Test("Enforced issuance distinguishes unavailable trust evaluation from a rejected certificate", arguments: [false, true])
	func reportsTrustEvaluationUnavailable(hasAnchors: Bool) async throws {
		let unrelatedCertificate = try Data(contentsOf: #require(Bundle.module.url(forResource: "pidissuerca02_ut", withExtension: "der")))
		let source = TrustSource.staticList(.init(anchorsPerContext: hasAnchors ? [.pid: [unrelatedCertificate]] : [:],
			method: .directTrust, contextTypeMappings: ["urn:eudi:pid:1": .pid], revocationPolicy: .disabled))
		let service = try makeVciService(trustConfiguration: TrustConfiguration(trustSource: source))
		let (outcome, issueReq) = try makeIssuanceOutcome(notificationId: nil)

		do {
			_ = try await service.finalizeIssuing(issueOutcome: outcome, docType: "urn:eudi:pid:1",
				format: .sdjwt, issueReq: issueReq, deleteId: nil)
			Issue.record("Issuance should fail under the enforce policy")
		} catch let error as WalletError {
			#expect(error.code == (hasAnchors ? .trustError : .trustEvaluationUnavailable))
		}
	}
	#endif

	// Re-enable after replacing sjwt-pid-python.txt; expiration prevents reaching the notification scenario.
	@Test("sends credentialAccepted after storage succeeds when notificationId is present", .disabled("SD-JWT PID fixture expired on 2026-09-09"))
	func testSendsAcceptedNotificationOnStorageSuccess() async throws {
		let spy = SpyIssuer()
		let service = try makeVciService()
		let (outcome, issueReq) = try makeIssuanceOutcome(notificationId: "test-notif-id")

		_ = try await service.finalizeIssuing(
			issueOutcome: outcome,
			docType: "urn:eu:europa:ec:eudi:pid:1",
			format: .sdjwt,
			issueReq: issueReq,
			deleteId: nil,
			issuer: spy
		)

		let notification = try await awaitNotification(from: spy)
		#expect(notification.event == .credentialAccepted)
		#expect(notification.id.value == "test-notif-id")
	}

	// Re-enable after replacing sjwt-pid-python.txt; expiration prevents reaching the notification scenario.
	@Test("sends credentialFailure when storage fails and notificationId is present", .disabled("SD-JWT PID fixture expired on 2026-09-09"))
	func testSendsFailureNotificationOnStorageError() async throws {
		let spy = SpyIssuer()
		let storeError = NSError(domain: "TestStorage", code: 1, userInfo: [NSLocalizedDescriptionKey: "disk full"])
		let service = try makeVciService(storageService: FailingStorageService(saveError: storeError))
		let (outcome, issueReq) = try makeIssuanceOutcome(notificationId: "test-notif-id")

		await #expect(throws: (any Error).self) {
			_ = try await service.finalizeIssuing(
				issueOutcome: outcome,
				docType: "urn:eu:europa:ec:eudi:pid:1",
				format: .sdjwt,
				issueReq: issueReq,
				deleteId: nil,
				issuer: spy
			)
		}

		let notification = try await awaitNotification(from: spy)
		#expect(notification.event == .credentialFailure)
		#expect(notification.id.value == "test-notif-id")
		#expect(notification.eventDescription == storeError.localizedDescription)
	}

	// Re-enable after replacing sjwt-pid-python.txt; expiration prevents reaching the notification scenario.
	@Test("does not notify issuer when notificationId is absent", .disabled("SD-JWT PID fixture expired on 2026-09-09"))
	func testNoNotificationWhenNotificationIdAbsent() async throws {
		let spy = SpyIssuer()
		let service = try makeVciService()
		let (outcome, issueReq) = try makeIssuanceOutcome(notificationId: nil)

		_ = try await service.finalizeIssuing(
			issueOutcome: outcome,
			docType: "urn:eu:europa:ec:eudi:pid:1",
			format: .sdjwt,
			issueReq: issueReq,
			deleteId: nil,
			issuer: spy
		)

		let count = await spy.notifyCallCount
		#expect(count == 0)
	}

	// Re-enable after replacing sjwt-pid-python.txt; expiration prevents reaching the notification scenario.
	@Test("issuance succeeds even when notification call throws", .disabled("SD-JWT PID fixture expired on 2026-09-09"))
	func testIssuanceSucceedsWhenNotificationThrows() async throws {
		let spy = SpyIssuer(notifyError: NSError(domain: "TestNetwork", code: -1, userInfo: [NSLocalizedDescriptionKey: "network timeout"]))
		let service = try makeVciService()
		let (outcome, issueReq) = try makeIssuanceOutcome(notificationId: "test-notif-id")

		let document = try await service.finalizeIssuing(
			issueOutcome: outcome,
			docType: "urn:eu:europa:ec:eudi:pid:1",
			format: .sdjwt,
			issueReq: issueReq,
			deleteId: nil,
			issuer: spy
		)

		_ = try await awaitNotification(from: spy)
		#expect(document.id == issueReq.id)
		#expect(await spy.notifyCallCount == 1)
	}

	@Test("Accepts issued credentials of the requested type")
	func acceptsIssuedCredentialsOfRequestedType() throws {
		let credentials = try ["sjwt-pid-python", "sjwt-pid-kotlin"].map { try #require(Data(name: $0, ext: "txt", from: Bundle.module)) }
		try OpenId4VciService.validateIssuedCredentialTypes(credentials, format: .sdjwt, configuration: makeCredentialConfiguration())
	}

	// Another vct, no vct, and a batch whose second credential has another vct.
	@Test("Rejects an issued SD-JWT VC whose vct is not the requested one", arguments: [["sjwt-pid-de"], ["sjwt-mdl"], ["sjwt-pid-python", "sjwt-pid-de"]])
	func rejectsIssuedSdJwtOfAnotherType(resources: [String]) throws {
		let credentials = try resources.map { try #require(Data(name: $0, ext: "txt", from: Bundle.module)) }
		do {
			try OpenId4VciService.validateIssuedCredentialTypes(credentials, format: .sdjwt, configuration: makeCredentialConfiguration())
			Issue.record("A credential of another type should be rejected")
		} catch let error as WalletError {
			#expect(error.code == .issuanceRequestFailed)
		}
	}

	@Test("Compares the doc type of an issued mdoc with the requested doc type")
	func comparesIssuedMdocDocType() throws {
		let raw = try #require(Data(name: "mdoc-mdl", ext: "txt", from: Bundle.module))
		let base64Url = try #require(String(data: raw, encoding: .utf8)).trimmingCharacters(in: .whitespacesAndNewlines)
		let mdoc = try #require(Data(base64URLEncoded: base64Url))
		try OpenId4VciService.validateIssuedCredentialTypes([mdoc], format: .cbor, configuration: makeCredentialConfiguration(docType: "org.iso.18013.5.1.mDL", vct: nil, format: .cbor))
		do {
			try OpenId4VciService.validateIssuedCredentialTypes([mdoc], format: .cbor, configuration: makeCredentialConfiguration(docType: "eu.europa.ec.eudi.pid.1", vct: nil, format: .cbor))
			Issue.record("An mdoc of another doc type should be rejected")
		} catch let error as WalletError {
			#expect(error.code == .issuanceRequestFailed)
		}
	}

	@Test("finalizeIssuing rejects a credential of another type before validating or storing it")
	func finalizeIssuingRejectsCredentialOfAnotherType() async throws {
		let service = try makeVciService()
		let (outcome, issueReq) = try makeIssuanceOutcome(notificationId: nil, vct: "urn:eudi:pid:de:1")

		do {
			_ = try await service.finalizeIssuing(issueOutcome: outcome, docType: "urn:eudi:pid:de:1",
				format: .sdjwt, issueReq: issueReq, deleteId: nil)
			Issue.record("A credential of another type should be rejected")
		} catch let error as WalletError {
			#expect(error.code == .issuanceRequestFailed)
		}
		#expect(await service.storage.getDocumentModel(id: issueReq.id) == nil)
	}
}

actor NotificationSignal {
	private var stored: NotificationObject?
	private var waiter: CheckedContinuation<NotificationObject, Never>?

	func signal(_ notification: NotificationObject) {
		stored = notification
		waiter?.resume(returning: notification)
		waiter = nil
	}

	func wait() async -> NotificationObject {
		if let stored { self.stored = nil; return stored }
		return await withCheckedContinuation { waiter = $0 }
	}
}

actor SpyIssuer: IssuerType {
    func refresh(authorizedRequest: AuthorizedRequest, dPopNonce: Nonce?) async throws -> AuthorizedRequest {
		return authorizedRequest
    }

	var notifyCallCount = 0
	var notifyError: Error?
	let signal: NotificationSignal

	init(signal: NotificationSignal = NotificationSignal(), notifyError: Error? = nil) {
		self.signal = signal
		self.notifyError = notifyError
	}

	func notify(authorizedRequest: AuthorizedRequest, notification: NotificationObject, dPopNonce: Nonce?) async throws {
		notifyCallCount += 1
		await signal.signal(notification)
		if let error = notifyError { throw error }
	}

	func setDeferredResponseEncryptionSpec(_ spec: IssuanceResponseEncryptionSpec?) async {}
	func prepareAuthorizationRequest(credentialOffer: CredentialOffer, additionalAuthorizationParameters: [String: String]?) async throws -> AuthorizationRequested { fatalError("stub") }
	func authorizeWithPreAuthorizationCode(credentialOffer: CredentialOffer, authorizationCode: IssuanceAuthorization, client: Client, transactionCode: String?, authorizationDetailsInTokenRequest: AuthorizationDetailsInTokenRequest) async throws -> AuthorizedRequest { fatalError("stub") }
	func authorizeWithAuthorizationCode(serverState: String, request: AuthorizationRequested, authorizationCode: AuthorizationCode, authorizationDetailsInTokenRequest: AuthorizationDetailsInTokenRequest, grant: Grants, issuerFromRedirect: URL?) async throws -> AuthorizedRequest { fatalError("stub") }
	func requestCredential(request: AuthorizedRequest, bindingKeys: [BindingKey], requestPayload: IssuanceRequestPayload, responseEncryptionSpecProvider: @Sendable (CredentialResponseEncryption) -> IssuanceResponseEncryptionSpec?) async throws -> SubmittedRequest { fatalError("stub") }
	func requestDeferredCredential(request: AuthorizedRequest, transactionId: TransactionId, dPopNonce: Nonce?) async throws -> DeferredCredentialIssuanceResponse { fatalError("stub") }
	func refresh(clientId: String, authorizedRequest: AuthorizedRequest, dPopNonce: Nonce?) async throws -> AuthorizedRequest { fatalError("stub") }
	func refresh(client: Client, authorizedRequest: AuthorizedRequest, dPopNonce: Nonce?) async throws -> AuthorizedRequest { fatalError("stub") }
}

actor FailingStorageService: DataStorageService {
	let saveError: Error
	init(saveError: Error = NSError(domain: "TestStorage", code: 1, userInfo: [NSLocalizedDescriptionKey: "disk full"])) {
		self.saveError = saveError
	}
	func loadDocument(id: String, status: WalletStorage.DocumentStatus) async throws -> WalletStorage.Document? { nil }
	func loadDocumentMetadata(id: String, status: WalletStorage.DocumentStatus) async throws -> DocMetadata? { nil }
	func loadDocuments(status: WalletStorage.DocumentStatus) async throws -> [WalletStorage.Document]? { [] }
	func saveDocument(_ document: WalletStorage.Document, batch: [WalletStorage.Document]?, allowOverwrite: Bool) async throws { throw saveError }
	func deleteDocument(id: String, status: WalletStorage.DocumentStatus) async throws {}
	func deleteDocuments(status: WalletStorage.DocumentStatus) async throws {}
	func deleteDocumentCredential(id: String, index: Int) async throws {}
}

final class TestWalletProviderClient: WalletAttestationsProvider {
	public func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String {
		return ""
	}

	public func getKeysAttestation(keys: [any JOSESwift.JWK], nonce: String?) async throws -> String {
		return ""
	}
}
#endif
