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

#if openid4vci
import Foundation
import Testing
import OpenID4VCI
import MdocDataModel18013
import MdocSecurity18013
import WalletStorage

@testable import EudiWalletKit

extension MetadataCacheTests.DeferredIssuerMetadataTests {
	var issuerURL: String { "https://ec.dev.issuer.eudiw.dev" }

	@Test("The deferred issuer carries the issuer metadata with the request encryption keys")
	func deferredIssuerHasRequestEncryption() async throws {
		let networking = MetadataNetworking(issuerURL: issuerURL)
		let storageService = TestDataStorageService()
		let config = OpenId4VciConfiguration(credentialIssuerURL: issuerURL, clientId: "wallet-dev", requireDpop: false, issuerMetadataPolicy: .ignoreSigned)
		#if canImport(EudiEtsi1196x2)
		let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource, defaultPolicy: .warning)
		#else
		let trustConfig = TrustConfiguration(rootIaca: [], defaultPolicy: .warning)
		#endif
		let service = try OpenId4VciService(uiCulture: nil, config: config, networking: networking, storage: StorageManager(storageService: storageService), storageService: storageService, trustConfig: trustConfig, localAuthenticationContext: ThreadSafeAuthContext())
		OpenId4VciService.clearIssuerAndAuthorizationMetadataCache()
		let endpoint = try JSONDecoder().decode(CredentialIssuerEndpoint.self, from: Data("\"\(issuerURL)/deferred_credential\"".utf8))
		let model = DeferredIssuanceModel(deferredCredentialEndpoint: endpoint, transactionId: try TransactionId(value: "tx-1"), publicKeys: [], derKeyData: nil, timeStamp: 0, interval: nil, dpopKeyId: nil)
		let configuration = CredentialConfiguration(
			configurationIdentifier: try CredentialConfigurationIdentifier(value: "eu.europa.ec.eudi.pid.1"),
			credentialIssuerIdentifier: issuerURL, vct: "urn:eu:europa:ec:eudi:pid:1",
			supportsAttestationProofType: false, supportsJwtProofTypeWithAttestation: false,
			supportsPlainJwtProof: true,
			credentialSigningAlgValuesSupported: ["ES256"], dpopSigningAlgValuesSupported: nil, clientAttestationPopSigningAlgValuesSupported: nil,
			issuerDisplay: [], display: [], claims: [], format: .sdjwt,
			defaultCredentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1))

		let issuer = try await service.getIssuerForDeferred(data: model, configuration: configuration)

		let metadata = await issuer.issuerMetadata
		#expect(metadata.deferredCredentialEndpoint?.url.absoluteString == "https://dev.issuer.eudiw.dev/deferred_credential")
		guard case .notRequired(let jwks, _, _) = metadata.credentialRequestEncryption else {
			Issue.record("The deferred issuer has no request encryption keys")
			return
		}
		#expect(!jwks.isEmpty)
	}

	@Test("Persists and publishes authorization after refreshing a rejected deferred access token", arguments: [false, true])
	func refreshesRejectedToken(rotateRefreshToken: Bool) async throws {
		let (service, networking, storage, deferredDoc, options) = try await makeDeferredPoll(rotateRefreshToken: rotateRefreshToken)
		let result = try await service.requestDeferredIssuance(deferredDoc: deferredDoc, credentialOptions: options)

		let requests = await networking.requests
		#expect(requests == ["Bearer rejected-token", "refresh", "Bearer renewed-token"])
		#expect(result.status == .deferred)
		#expect(result.id == deferredDoc.id)
		#expect(result.deferredIssuanceInterval == 15)
		let metadata = try #require(DocMetadata(from: result.metadata))
		let authorized = try JSONDecoder().decode(AuthorizedRequestData.self, from: #require(metadata.authorizedRequestData))
		#expect(authorized.accessToken.accessToken == "renewed-token")
		#expect(authorized.refreshToken?.refreshToken == (rotateRefreshToken ? "rotated-token" : "refresh-token"))

		let published = await MainActor.run { storage.deferredDocuments }
		#expect(published.map(\.id) == [result.id])
		#expect(published.first?.metadata == result.metadata)
		#expect(published.first?.deferredIssuanceInterval == 15)

		let reopenedStorage = StorageManager(storageService: storage.storageService)
		let reloaded = try await reopenedStorage.loadDocuments(status: .deferred, uiCulture: nil)
		#expect(reloaded?.first?.metadata == result.metadata)
		#expect(reloaded?.first?.deferredIssuanceInterval == 15)

		let nextPollDocument = try #require(reloaded?.first)
		_ = try await service.requestDeferredIssuance(deferredDoc: nextPollDocument, credentialOptions: options)
		let subsequentRequests = await networking.requests
		#expect(subsequentRequests == requests + ["Bearer renewed-token"])
	}

	@Test("Propagates invalid_token when refresh is unavailable or the retried token is rejected", arguments: [false, true])
	func boundsRejectedTokenRetry(hasRefreshToken: Bool) async throws {
		let (service, networking, _, deferredDoc, options) = try await makeDeferredPoll(hasRefreshToken: hasRefreshToken, rejectRenewedToken: true)
		do {
			_ = try await service.requestDeferredIssuance(deferredDoc: deferredDoc, credentialOptions: options)
			Issue.record("Expected the issuer's invalid_token error")
		} catch CredentialIssuanceError.invalidToken {}
		let expected = hasRefreshToken ? ["Bearer rejected-token", "refresh", "Bearer renewed-token"] : ["Bearer rejected-token"]
		let requests = await networking.requests
		#expect(requests == expected)
	}

	private func makeDeferredPoll(hasRefreshToken: Bool = true, rotateRefreshToken: Bool = false,
		rejectRenewedToken: Bool = false) async throws -> (OpenId4VciService, DeferredPollNetworking, StorageManager, WalletStorage.Document, CredentialOptions) {
		SecureAreaRegistry.shared.register(secureArea: SoftwareSecureArea.create(storage: InMemorySecureKeyStorage()))
		let issuerURL = "https://deferred-poll.example"
		let networking = DeferredPollNetworking(issuerURL: issuerURL, rotateRefreshToken: rotateRefreshToken, rejectRenewedToken: rejectRenewedToken)
		let storageService = try SwiftDataStorageService(isStoredInMemoryOnly: true)
		let storage = StorageManager(storageService: storageService)
		let config = OpenId4VciConfiguration(credentialIssuerURL: issuerURL, clientId: "test-wallet",
			requireDpop: false, issuerMetadataPolicy: .ignoreSigned)
		#if canImport(EudiEtsi1196x2)
		let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
		#else
		let trustConfig = TrustConfiguration(rootIaca: [])
		#endif
		let service = try OpenId4VciService(uiCulture: nil, config: config, networking: networking,
			storage: storage, storageService: storageService,
			trustConfig: trustConfig, localAuthenticationContext: ThreadSafeAuthContext())
		let options = CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1)
		let model = try JSONDecoder().decode(DeferredIssuanceModel.self, from: Data("""
			{"deferredCredentialEndpoint":"\(issuerURL)/deferred","transactionId":{"value":"tx-1"},"publicKeys":[],"timeStamp":0}
			""".utf8))
		var accessToken = try IssuanceAccessToken(accessToken: "rejected-token", tokenType: .bearer)
		accessToken.expiresIn = nil
		let authorized = AuthorizedRequest(
			accessToken: accessToken,
			refreshToken: hasRefreshToken ? try IssuanceRefreshToken(refreshToken: "refresh-token") : nil,
			credentialIdentifiers: nil, timeStamp: 0, dPopNonce: nil, grantType: nil)
		let metadata = DocMetadata(credentialIssuerIdentifier: issuerURL, configurationIdentifier: "pid", docType: "urn:eudi:pid:1",
			display: nil, issuerDisplay: nil, claims: nil, authorizedRequestData: try JSONEncoder().encode(AuthorizedRequestData(from: authorized)),
			keyOptions: KeyOptions(secureAreaName: SoftwareSecureArea.name), credentialOptions: options)
		let document = WalletStorage.Document(id: UUID().uuidString, docType: metadata.docType, docDataFormat: .sdjwt,
			data: try JSONEncoder().encode(model), docKeyInfo: nil, createdAt: nil, metadata: metadata.toData(),
			displayName: nil, status: .deferred)
		try await storageService.saveDocument(document, batch: nil, allowOverwrite: false)
		try await storage.loadDocuments(status: .deferred, uiCulture: nil)
		return (service, networking, storage, document, options)
	}
}

/// Serves the issuer metadata fixture and a minimal authorization server metadata document.
private actor MetadataNetworking: Networking {
	private let issuerURL: String

	init(issuerURL: String) { self.issuerURL = issuerURL }

	func data(from url: URL) async throws -> (Data, URLResponse) {
		let body: Data
		if url.absoluteString.contains("openid-credential-issuer") {
			body = Data(name: "dev-python-openid-credential-issuer", ext: "json", from: Bundle.module)!
		} else {
			let json = ["issuer": issuerURL, "authorization_endpoint": "\(issuerURL)/authorize", "token_endpoint": "\(issuerURL)/token", "pushed_authorization_request_endpoint": "\(issuerURL)/par", "response_types_supported": ["code"]] as [String: Any]
			body = try JSONSerialization.data(withJSONObject: json)
		}
		let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
		return (body, response)
	}

	func data(for request: URLRequest) async throws -> (Data, URLResponse) {
		try await data(from: request.url!)
	}
}

private actor DeferredPollNetworking: Networking {
	let issuerURL: String
	let rotateRefreshToken: Bool
	let rejectRenewedToken: Bool
	private(set) var requests: [String] = []

	init(issuerURL: String, rotateRefreshToken: Bool, rejectRenewedToken: Bool) {
		self.issuerURL = issuerURL
		self.rotateRefreshToken = rotateRefreshToken
		self.rejectRenewedToken = rejectRenewedToken
	}

	func data(from url: URL) async throws -> (Data, URLResponse) {
		if url.path.contains("openid-credential-issuer") {
			return response(url, """
				{"credential_issuer":"\(issuerURL)", "credential_endpoint":"\(issuerURL)/credential",
				 "deferred_credential_endpoint":"\(issuerURL)/deferred", "authorization_servers":["\(issuerURL)"],
				 "credential_configurations_supported":{"pid":{"format":"dc+sd-jwt","vct":"urn:eudi:pid:1"}}}
				""")
		}
		return response(url, """
			{"issuer":"\(issuerURL)","authorization_endpoint":"\(issuerURL)/authorize",
			 "token_endpoint":"\(issuerURL)/token","response_types_supported":["code"]}
			""")
	}

	func data(for request: URLRequest) async throws -> (Data, URLResponse) {
		let url = try #require(request.url)
		switch url.path {
		case "/token":
			requests.append("refresh")
			let body = try #require(request.httpBody.flatMap { String(data: $0, encoding: .utf8) })
			#expect(body.contains("grant_type=refresh_token"))
			#expect(body.contains("refresh_token=refresh-token"))
			let refreshToken = rotateRefreshToken ? #", "refresh_token":"rotated-token""# : ""
			return response(url, """
				{"token_type":"Bearer","access_token":"renewed-token","expires_in":600\(refreshToken)}
				""")
		case "/deferred":
			let authorization = try #require(request.value(forHTTPHeaderField: "Authorization"))
			requests.append(authorization)
			if authorization == "Bearer rejected-token" || rejectRenewedToken {
				return response(url, #"{"error":"invalid_token"}"#, statusCode: 401)
			}
			return response(url, #"{"transaction_id":"tx-1","interval":15}"#, statusCode: 202)
		default:
			return try await data(from: url)
		}
	}

	private func response(_ url: URL, _ body: String, statusCode: Int = 200) -> (Data, URLResponse) {
		(Data(body.utf8), HTTPURLResponse(url: url, statusCode: statusCode, httpVersion: nil,
			headerFields: ["Content-Type": "application/json"])!)
	}
}
#endif
