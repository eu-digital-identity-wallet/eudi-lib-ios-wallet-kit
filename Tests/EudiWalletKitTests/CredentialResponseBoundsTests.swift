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
import Security
import WalletStorage
import SwiftyJSON
import MdocDataModel18013

/// An issuer response must not crash the wallet.
struct CredentialResponseBoundsTests {

	private func makeConfiguration() throws -> CredentialConfiguration {
		CredentialConfiguration(
			configurationIdentifier: try CredentialConfigurationIdentifier(value: "eu.europa.ec.eudi.pid.1"),
			credentialIssuerIdentifier: "https://issuer.example.com",
			vct: "urn:eu:europa:ec:eudi:pid:1",
			supportsAttestationProofType: false,
			supportsJwtProofTypeWithAttestation: false,
			supportsPlainJwtProof: true,
			credentialSigningAlgValuesSupported: ["ES256"],
			dpopSigningAlgValuesSupported: nil,
			clientAttestationPopSigningAlgValuesSupported: nil,
			issuerDisplay: [],
			display: [],
			claims: [],
			format: .sdjwt,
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

	private func handle(_ credentials: [Credential], keyCount: Int) async throws -> IssuanceOutcome {
		try await OpenId4VciService.handleCredentialResponse(
			credentials: credentials,
			publicKeys: (0..<keyCount).map { Data([UInt8($0)]) },
			configuration: try makeConfiguration(),
			authorized: try makeAuthorizedRequest(),
			notificationId: nil,
			logger: logger
		)
	}

	@Test func moreStringCredentialsThanKeysThrows() async throws {
		await #expect(throws: WalletError.self) {
			_ = try await handle([.string("a"), .string("b"), .string("c")], keyCount: 2)
		}
	}

	@Test func moreJsonCredentialsThanKeysThrows() async throws {
		let array = JSON([["credential": "a"], ["credential": "b"], ["credential": "c"]])
		await #expect(throws: WalletError.self) {
			_ = try await handle([.json(array)], keyCount: 2)
		}
	}

	@Test func eachCredentialGetsItsKey() async throws {
		let outcome = try await handle([.string("a"), .string("b")], keyCount: 2)
		guard case let .issued(data, _, _, _) = outcome else {
			Issue.record("Expected an issued outcome")
			return
		}
		#expect(data.map(\.publicKey) == [Data([0]), Data([1])])
	}

	@Test func eachCredentialInSeveralArraysGetsItsKey() async throws {
		let first = JSON([["credential": "a"], ["credential": "b"]])
		let second = JSON([["credential": "c"]])
		let outcome = try await handle([.json(first), .string("d"), .json(second)], keyCount: 4)
		guard case let .issued(data, _, _, _) = outcome else {
			Issue.record("Expected an issued outcome")
			return
		}
		#expect(data.map(\.publicKey) == [Data([0]), Data([1]), Data([2]), Data([3])])
	}

	@Test func moreCredentialsInSeveralArraysThanKeysThrows() async throws {
		let first = JSON([["credential": "a"], ["credential": "b"]])
		let second = JSON([["credential": "c"], ["credential": "d"]])
		await #expect(throws: WalletError.self) {
			_ = try await handle([.json(first), .json(second)], keyCount: 2)
		}
	}

	@Test func fewerCredentialsThanKeysIsAccepted() async throws {
		let outcome = try await handle([.string("a")], keyCount: 3)
		guard case let .issued(data, _, _, _) = outcome else {
			Issue.record("Expected an issued outcome")
			return
		}
		#expect(data.map(\.publicKey) == [Data([0])])
	}

	@Test(arguments: [1, 2, 3])
	func keepsOnlyIssuedCredentialKeys(credentialCount: Int) async throws {
		let secureArea = KeyAttestationTestSecureArea.shared
		SecureAreaRegistry.shared.register(secureArea: secureArea)
		let request = try IssueRequest(
			credentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 3),
			keyOptions: KeyOptions(secureAreaName: KeyAttestationTestSecureArea.name)
		)
		_ = try await request.createKeyBatch()
		let storage = await secureArea.getStorage()
		let authenticationContext = ThreadSafeAuthContext()
		let originalRecord = try await storage.readKeyInfo(id: request.id)
		let originalFirstKey = try await storage.readKeyData(id: request.id, index: 0, authenticationContext: authenticationContext)
		if credentialCount < 3 {
			// Model an interrupted cleanup that deleted a surplus key before updating the record.
			try await secureArea.deleteKeyBatch(id: request.id, startIndex: 2, batchSize: 1)
		}

		for _ in 0..<2 {
			try await OpenId4VciService.removeUnusedIssuanceKeys(for: request, credentialCount: credentialCount)
			let updatedRecord = try await storage.readKeyInfo(id: request.id)
			let updatedBatch = try #require(KeyBatchInfo(from: updatedRecord[kSecValueData as String]))
			#expect(updatedBatch.usedCounts == Array(repeating: 0, count: credentialCount))
			#expect(updatedRecord.filter { $0.key != kSecValueData as String } == originalRecord.filter { $0.key != kSecValueData as String })
			#expect(try await storage.readKeyData(id: request.id, index: 0, authenticationContext: authenticationContext) == originalFirstKey)
			for index in 0..<3 {
				let key = try await storage.readKeyData(id: request.id, index: index, authenticationContext: authenticationContext)
				#expect(key.isEmpty == (index >= credentialCount))
			}
		}
	}

	@Test func countsOnlyIssuedCredentialsInAnExistingBatch() async throws {
		let secureArea = KeyAttestationTestSecureArea.shared
		SecureAreaRegistry.shared.register(secureArea: secureArea)
		let request = try IssueRequest(
			credentialOptions: CredentialOptions(credentialPolicy: .oneTimeUse, batchSize: 3),
			keyOptions: KeyOptions(secureAreaName: KeyAttestationTestSecureArea.name)
		)
		_ = try await request.createKeyBatch()
		let docKeyInfo = DocKeyInfo(secureAreaName: request.secureAreaName, batchSize: 1, credentialPolicy: .oneTimeUse)
		let document = WalletStorage.Document(id: request.id, docType: "urn:test", docDataFormat: .sdjwt,
			data: Data(), docKeyInfo: docKeyInfo.toData(), createdAt: nil, metadata: nil, displayName: nil, status: .issued)
		let service = try SwiftDataStorageService(isStoredInMemoryOnly: true)
		try await service.saveDocument(document, batch: [document], allowOverwrite: false)
		let manager = StorageManager(storageService: service)
		let initial = try await manager.getCredentialsUsageCount(id: request.id)
		#expect(initial?.total == 1)
		#expect(initial?.remaining == 1)

		_ = try await secureArea.updateKeyBatchInfo(id: request.id, keyIndex: 0)
		let used = try await manager.getCredentialsUsageCount(id: request.id)
		#expect(used?.total == 1)
		#expect(used?.remaining == 0)
	}

	@Test func deferredIssuanceWithoutEndpointThrows() throws {
		let metadata = try JSONDecoder().decode(
			CredentialIssuerMetadata.self,
			from: Data(#"{"credential_issuer":"https://issuer.example.com","credential_endpoint":"https://issuer.example.com/credential","credential_configurations_supported":{}}"#.utf8)
		)
		#expect(throws: WalletError.self) {
			_ = try OpenId4VciService.deferredCredentialEndpoint(of: metadata)
		}
	}
}
#endif
