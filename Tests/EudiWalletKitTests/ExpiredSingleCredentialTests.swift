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
import CryptoKit
import Testing
import MdocDataModel18013
import MdocDataTransfer18013
import MdocSecurity18013
import WalletStorage
@testable import EudiWalletKit

@Suite("Expiry of single-credential documents in a presentation", .serialized)
struct ExpiredSingleCredentialTests {
    @Test("An expired document with a single credential is not offered for presentation", arguments: [CredentialPolicy.rotateUse, .oneTimeUse])
    func dropsExpiredSingleCredential(policy: CredentialPolicy) async throws {
        let storage = ExpiryTestStorage()
        let wallet = try makeWallet(storage: storage)
        let expired = try await makeDocument(policy: policy, expiresAt: Date(timeIntervalSinceNow: -3600))
        let valid = try await makeDocument(policy: policy, expiresAt: Date(timeIntervalSinceNow: 3600))
        await storage.set([expired, valid])
        try await wallet.loadAllDocuments()

        let (parameters, candidates) = try await wallet.prepareServiceDataParameters()
        #expect(candidates.map(\.id) == [valid.id])
        #expect(parameters.documentData[expired.id] == nil)
        #expect(parameters.docKeyInfos[expired.id] == nil)
        #expect(parameters.documentData[valid.id] != nil)
    }

    @Test("An SD-JWT without exp is offered while credentials remain", arguments: [CredentialPolicy.rotateUse, .oneTimeUse])
    func presentsWithoutExpiry(policy: CredentialPolicy) async throws {
        let storage = ExpiryTestStorage()
        let wallet = try makeWallet(storage: storage)
        let document = try await makeDocument(policy: policy, expiresAt: nil)
        await storage.set([document])

        let (parameters, candidates) = try await wallet.prepareServiceDataParameters()
        #expect(candidates.map(\.id) == [document.id])
        #expect(parameters.documentData[document.id] == document.data)
        #expect(parameters.docKeyInfos[document.id] != nil)

        if policy == .oneTimeUse {
            let model = try #require(wallet.storage.getDocumentModel(id: document.id))
            model.credentialsUsageCounts = try CredentialsUsageCounts(total: 1, remaining: 0)
            let (after, remaining) = try await wallet.prepareServiceDataParameters()
            #expect(remaining.isEmpty)
            #expect(after.documentData[document.id] == nil)
        }
    }

    @Test("Consent for a document type offers only the unexpired credential")
    @MainActor
    func excludesExpiredCredentialFromConsent() async throws {
        let storage = ExpiryTestStorage()
        let wallet = try makeWallet(storage: storage)
        let expired = try await makeDocument(policy: .rotateUse, expiresAt: .now.addingTimeInterval(-3600))
        let valid = try await makeDocument(policy: .rotateUse, expiresAt: .now.addingTimeInterval(3600))
        await storage.set([expired, valid])

        let service = FaultPresentationService(msg: "No verifier transport needed")
        let session = await wallet.beginPresentation(service: service, sessionTransactionLogger: nil)
        #expect(Set(session.docIdToPresentInfo.keys) == [valid.id])

        let request = UserRequestInfo(
            docDataFormats: [valid.docType: .sdjwt],
            itemsRequested: [valid.docType: ["": [RequestItem(elementPath: ["family_name"])]]],
            requestName: "consent"
        )
        try session.decodeRequest([request])
        #expect(session.disclosedDocumentSets.flatMap(\.docElements).map(\.docId) == [valid.id])
    }

    @Test("Presentation loads missing models and refreshes them when an issued ID changes")
    func refreshesIssuedModels() async throws {
        let storage = ExpiryTestStorage()
        let wallet = try makeWallet(storage: storage)
        let valid = try await makeDocument(policy: .rotateUse, expiresAt: .now.addingTimeInterval(3600))
        await storage.set([valid])
        _ = try await wallet.prepareServiceDataParameters()
        let model = try #require(wallet.storage.getDocumentModel(id: valid.id))
        _ = try await wallet.prepareServiceDataParameters()
        #expect(wallet.storage.getDocumentModel(id: valid.id) === model)

        let expired = try await makeDocument(policy: .rotateUse, expiresAt: .now.addingTimeInterval(-3600))
        await storage.set([expired])
        let (parameters, _) = try await wallet.prepareServiceDataParameters()
        #expect(wallet.storage.docModels.map(\.id) == [expired.id])
        #expect(parameters.documentData[expired.id] == nil)
    }

    private func makeWallet(storage: ExpiryTestStorage) throws -> EudiWallet {
        SecureAreaRegistry.shared.register(secureArea: ExpiryTestSecureArea.shared)
        #if canImport(EudiEtsi1196x2)
        let trust = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
        #else
        let trust = TrustConfiguration(rootIaca: [])
        #endif
        return try EudiWallet(eudiWalletConfig: EudiWalletConfiguration(serviceName: "expiry-\(UUID().uuidString)"), trustConfig: trust, storageService: storage)
    }

    // A stored SD-JWT PID from the fixture with one credential, with an optional expiry.
    private func makeDocument(policy: CredentialPolicy, expiresAt: Date?) async throws -> WalletStorage.Document {
        let id = UUID().uuidString
        _ = try await ExpiryTestSecureArea.shared.createKeyBatch(id: id, credentialOptions: .init(credentialPolicy: policy, batchSize: 1), keyOptions: .init(curve: .P256))
        let source = try #require(Data(name: "sjwt-pid-python", ext: "txt", from: Bundle.module))
        var parts = String(decoding: source, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "~")
        var jwt = parts[0].components(separatedBy: ".")
        let payloadData = try #require(Data(base64URLEncoded: jwt[1]))
        var payload = try #require(JSONSerialization.jsonObject(with: payloadData) as? [String: Any])
        payload["exp"] = expiresAt.map { Int($0.timeIntervalSince1970) }
        jwt[1] = try JSONSerialization.data(withJSONObject: payload).base64URLEncodedString()
        parts[0] = jwt.joined(separator: ".")
        let keyInfo = DocKeyInfo(secureAreaName: ExpiryTestSecureArea.name, batchSize: 1, credentialPolicy: policy).toData()
        return WalletStorage.Document(id: id, docType: "urn:eudi:pid:1", docDataFormat: .sdjwt, data: Data(parts.joined(separator: "~").utf8),
            docKeyInfo: keyInfo, createdAt: Date(), metadata: nil, displayName: nil, status: .issued)
    }
}

private actor ExpiryTestStorage: DataStorageService {
    private var documents = [WalletStorage.Document]()
    func set(_ documents: [WalletStorage.Document]) { self.documents = documents }
    func loadDocument(id: String, status: DocumentStatus) async throws -> WalletStorage.Document? {
        status == .issued ? documents.first { $0.id == id } : nil
    }
    func loadDocumentMetadata(id: String, status: DocumentStatus) async throws -> DocMetadata? { nil }
    func loadDocuments(status: DocumentStatus) async throws -> [WalletStorage.Document]? { status == .issued ? documents : [] }
    func saveDocument(_ document: WalletStorage.Document, batch: [WalletStorage.Document]?, allowOverwrite: Bool) async throws {}
    func deleteDocument(id: String, status: DocumentStatus) async throws {}
    func deleteDocuments(status: DocumentStatus) async throws {}
    func deleteDocumentCredential(id: String, index: Int) async throws {}
}

private actor ExpiryTestSecureArea: SecureArea {
    static let name = "ExpiryTest"
    static let supportedEcCurves: [CoseEcCurve] = [.P256]
    static let shared = ExpiryTestSecureArea(storage: InMemorySecureKeyStorage())
    private let base: SoftwareSecureArea

    init(storage: any SecureKeyStorage) { base = .create(storage: storage) }
    nonisolated static func create(storage: any SecureKeyStorage) -> Self { .init(storage: storage) }

    func createKeyBatch(id: String, credentialOptions: CredentialOptions, keyOptions: KeyOptions?) async throws -> [CoseKey] {
        try await base.createKeyBatch(id: id, credentialOptions: credentialOptions, keyOptions: keyOptions)
    }
    func getPublicKey(id: String, index: Int, curve: CoseEcCurve) async throws -> CoseKey { try await base.getPublicKey(id: id, index: index, curve: curve) }
    func deleteKeyBatch(id: String, startIndex: Int, batchSize: Int) async throws { try await base.deleteKeyBatch(id: id, startIndex: startIndex, batchSize: batchSize) }
    func deleteKeyInfo(id: String) async throws { try await base.deleteKeyInfo(id: id) }
    func signature(id: String, index: Int, algorithm: SigningAlgorithm, dataToSign: Data, unlockData: Data?, authenticationContext: ThreadSafeAuthContext) async throws -> Data {
        try await base.signature(id: id, index: index, algorithm: algorithm, dataToSign: dataToSign, unlockData: unlockData, authenticationContext: authenticationContext)
    }
    func keyAgreement(id: String, index: Int, publicKey: CoseKey, unlockData: Data?, authenticationContext: ThreadSafeAuthContext) async throws -> SharedSecret {
        try await base.keyAgreement(id: id, index: index, publicKey: publicKey, unlockData: unlockData, authenticationContext: authenticationContext)
    }
    func getStorage() async -> any SecureKeyStorage { await base.getStorage() }
}
