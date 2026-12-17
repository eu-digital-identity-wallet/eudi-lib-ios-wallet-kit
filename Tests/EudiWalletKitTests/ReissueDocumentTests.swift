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

extension MetadataCacheTests.ReissueDocumentTests {
	@Test("Keeps the document and sends no request when its credential configuration has another type or format", arguments: [
		#"{"format":"dc+sd-jwt","vct":"urn:eudi:pid:2"}"#,
		#"{"format":"mso_mdoc","doctype":"eu.europa.ec.eudi.pid.1"}"#,
	])
	func keepsDocumentOfAnotherType(configuration: String) async throws {
		let (service, networking, storage, document, metadata, authorized) = try await makeReissue(configuration: configuration)
		do {
			_ = try await service.reissueDocument(documentId: document.id, docMetadata: metadata, authorized: authorized,
				credentialOptions: metadata.credentialOptions, keyOptions: metadata.keyOptions, backgroundOnly: true)
			Issue.record("Expected the reissuance to fail")
		} catch let error as WalletError {
			#expect(error.code == .reissuanceConfigurationMismatch)
			#expect(error.context["documentId"] == document.id)
			#expect(error.context["configurationIdentifier"] == "pid")
			#expect(error.context["documentType"] == "urn:eudi:pid:1")
			#expect(error.context["documentFormat"] == "sjwt")
		}
		#expect(await networking.requests.isEmpty)
		#expect(storage.getDocumentModel(id: document.id) != nil)
	}

	@Test("Refreshes the token when the credential configuration still has the type and format of the document")
	func refreshesTokenForDocumentOfSameType() async throws {
		let (service, networking, _, document, metadata, authorized) = try await makeReissue(configuration: #"{"format":"dc+sd-jwt","vct":"urn:eudi:pid:1"}"#)
		_ = try? await service.reissueDocument(documentId: document.id, docMetadata: metadata, authorized: authorized,
			credentialOptions: metadata.credentialOptions, keyOptions: metadata.keyOptions, backgroundOnly: true)
		#expect(await networking.requests == ["/token"])
	}

	/// Stores a `urn:eudi:pid:1` SD-JWT VC and serves `configuration` as the `pid` config
	private func makeReissue(configuration: String) async throws -> (OpenId4VciService, ReissueNetworking, StorageManager, WalletStorage.Document, DocMetadata, AuthorizedRequest) {
		SecureAreaRegistry.shared.register(secureArea: SoftwareSecureArea.create(storage: InMemorySecureKeyStorage()))
		let issuerURL = "https://reissue.example"
		let networking = ReissueNetworking(issuerURL: issuerURL, configuration: configuration)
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
		OpenId4VciService.clearIssuerAndAuthorizationMetadataCache()
		let metadata = DocMetadata(credentialIssuerIdentifier: issuerURL, configurationIdentifier: "pid", docType: "urn:eudi:pid:1",
			display: nil, issuerDisplay: nil, claims: nil, authorizedRequestData: nil,
			keyOptions: KeyOptions(secureAreaName: SoftwareSecureArea.name), credentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1))
		let sdJwt = try #require(Data(name: "sjwt-pid-python", ext: "txt", from: Bundle.module))
		let document = WalletStorage.Document(id: UUID().uuidString, docType: metadata.docType, docDataFormat: .sdjwt,
			data: sdJwt, docKeyInfo: nil, createdAt: .now, metadata: metadata.toData(),
			displayName: nil, status: .issued)
		try await storageService.saveDocument(document, batch: nil, allowOverwrite: false)
		try await storage.loadDocuments(status: .issued, uiCulture: nil)
		let authorized = AuthorizedRequest(
			accessToken: try IssuanceAccessToken(accessToken: "expired-token", tokenType: .bearer, expiresIn: 60),
			refreshToken: try IssuanceRefreshToken(refreshToken: "refresh-token"),
			credentialIdentifiers: nil, timeStamp: 0, dPopNonce: nil, grantType: nil)
		return (service, networking, storage, document, metadata, authorized)
	}
}

/// Serves the metadata, records every other request and answers it with a 500
private actor ReissueNetworking: Networking {
	let issuerURL: String
	let configuration: String
	private(set) var requests: [String] = []

	init(issuerURL: String, configuration: String) {
		self.issuerURL = issuerURL
		self.configuration = configuration
	}

	func data(from url: URL) async throws -> (Data, URLResponse) {
		if url.path.contains("openid-credential-issuer") {
			return response(url, """
				{"credential_issuer":"\(issuerURL)", "credential_endpoint":"\(issuerURL)/credential",
				 "authorization_servers":["\(issuerURL)"],
				 "credential_configurations_supported":{"pid":\(configuration)}}
				""")
		}
		return response(url, """
			{"issuer":"\(issuerURL)","authorization_endpoint":"\(issuerURL)/authorize",
			 "token_endpoint":"\(issuerURL)/token","response_types_supported":["code"]}
			""")
	}

	func data(for request: URLRequest) async throws -> (Data, URLResponse) {
		let url = try #require(request.url)
		if url.path.hasPrefix("/.well-known/") { return try await data(from: url) }
		requests.append(url.path)
		return response(url, #"{"error":"server_error"}"#, statusCode: 500)
	}

	private func response(_ url: URL, _ body: String, statusCode: Int = 200) -> (Data, URLResponse) {
		(Data(body.utf8), HTTPURLResponse(url: url, statusCode: statusCode, httpVersion: nil,
			headerFields: ["Content-Type": "application/json"])!)
	}
}
#endif
