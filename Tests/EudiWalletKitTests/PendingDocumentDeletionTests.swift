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
import Testing
import OpenID4VCI
import MdocDataModel18013
import WalletStorage

@testable import EudiWalletKit

@Suite("Deletion of a pending document")
struct PendingDocumentDeletionTests {
	@Test("Deletes a pending document of a dynamic issuance and logs no deletion transaction", arguments: [true, false])
	func deletesPendingDocument(byId: Bool) async throws {
		let (wallet, storageService, transactionLogger) = try makeWallet()
		let pending = try await makePendingDocument(in: wallet, storageService: storageService)
		#expect(pending.status == .pending)
		#expect(await MainActor.run { wallet.storage.pendingDocuments.map(\.id) } == [pending.id])
		#expect(try await (storageService.loadDocuments(status: .pending) ?? []).isEmpty)

		await #expect(throws: Never.self) {
			if byId { try await wallet.deleteDocument(id: pending.id, status: .pending) } else { try await wallet.deleteDocuments(status: .pending) }
		}

		#expect(await MainActor.run { wallet.storage.pendingDocuments.isEmpty })
		#expect(await transactionLogger.deletions.isEmpty)
	}

	private func makeWallet() throws -> (EudiWallet, SwiftDataStorageService, DeletionTransactionLogger) {
		let transactionLogger = DeletionTransactionLogger()
		let storageService = try SwiftDataStorageService(isStoredInMemoryOnly: true)
		let wallet = try EudiWallet(eudiWalletConfig: EudiWalletConfiguration(serviceName: "pending-\(UUID().uuidString)"),
			trustConfig: trustConfig, storageService: storageService,
			secureAreas: [KeyAttestationTestSecureArea.shared], transactionLogger: transactionLogger)
		return (wallet, storageService, transactionLogger)
	}

	/// Returns the document that `finalizeIssuing` creates for the pending outcome of a dynamic issuance
	private func makePendingDocument(in wallet: EudiWallet, storageService: SwiftDataStorageService) async throws -> WalletStorage.Document {
		let issuerURL = "https://pending.example"
		let service = try OpenId4VciService(uiCulture: nil, config: OpenId4VciConfiguration(credentialIssuerURL: issuerURL),
			networking: TestNetworking(metadata: Data()), storage: wallet.storage, storageService: storageService,
			trustConfig: trustConfig, localAuthenticationContext: ThreadSafeAuthContext())
		let credentialOptions = CredentialOptions(credentialPolicy: .rotateUse, batchSize: 1)
		let configuration = CredentialConfiguration(
			configurationIdentifier: try CredentialConfigurationIdentifier(value: "pid"), credentialIssuerIdentifier: issuerURL,
			vct: "urn:eudi:pid:1", supportsAttestationProofType: false, supportsJwtProofTypeWithAttestation: false,
			supportsPlainJwtProof: true, credentialSigningAlgValuesSupported: ["ES256"], dpopSigningAlgValuesSupported: nil,
			clientAttestationPopSigningAlgValuesSupported: nil, issuerDisplay: [], display: [], claims: [],
			format: .sdjwt, defaultCredentialOptions: credentialOptions)
		let model = PendingIssuanceModel(pendingReason: .presentation_request_url("openid4vp://?request_uri=https%3A%2F%2Fpending.example%2Frequest"),
			configuration: configuration, metadataKey: UUID().uuidString, pckeCodeVerifier: "verifier", pckeCodeVerifierMethod: "S256", state: "state")
		let issueReq = try IssueRequest(credentialOptions: credentialOptions, keyOptions: KeyOptions(secureAreaName: KeyAttestationTestSecureArea.name))
		return try await service.finalizeIssuing(issueOutcome: .pending(model), docType: configuration.vct, format: .sdjwt, issueReq: issueReq, deleteId: nil)
	}

	private var trustConfig: TrustConfiguration {
		#if canImport(EudiEtsi1196x2)
		TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
		#else
		TrustConfiguration(rootIaca: [])
		#endif
	}
}

private actor DeletionTransactionLogger: TransactionLogger {
	private(set) var deletions: [TransactionEntry] = []

	func log(transaction: TransactionEntry) async throws {
		if case .credentialDeletion = transaction { deletions.append(transaction) }
	}
}
