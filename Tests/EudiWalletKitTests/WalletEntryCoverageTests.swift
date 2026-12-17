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
import MdocDataTransfer18013
import Testing
import WalletStorage
@testable import EudiWalletKit

@Suite("Wallet entry point coverage")
struct WalletEntryCoverageTests {
    @Test("Rejects a service name containing a colon")
    func rejectsInvalidServiceName() throws {
        do {
            _ = try makeWallet(serviceName: "invalid:service")
            Issue.record("A colon in the service name should be rejected")
        } catch let error as WalletError {
            #expect(error.code == .invalidServiceName)
        }
    }

    #if openid4vci
    @Test("Rejects an invalid service name before validating issuer configurations")
    func validatesServiceNameBeforeIssuerConfigurations() throws {
        #if canImport(EudiEtsi1196x2)
        let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
        #else
        let trustConfig = TrustConfiguration(rootIaca: [])
        #endif
        do {
            _ = try EudiWallet(
                eudiWalletConfig: EudiWalletConfiguration(serviceName: "invalid:service"),
                trustConfig: trustConfig,
                openID4VciConfigurations: ["issuer": OpenId4VciConfiguration(credentialIssuerURL: nil)]
            )
            Issue.record("An invalid service name and issuer configuration should be rejected")
        } catch let error as WalletError {
            #expect(error.code == .invalidServiceName)
        }
    }
    #endif

    @Test("Preparation reports that an empty wallet has no presentable documents")
    func preparationWithoutDocuments() async throws {
        let wallet = try makeWallet()

        do {
            _ = try await wallet.prepareServiceDataParameters()
            Issue.record("An empty wallet should not prepare transfer parameters")
        } catch let error as WalletError {
            #expect(error.code == .noDocumentsAvailable)
            #expect(error.localizationKey == "request_data_no_document")
        }
    }

    @Test("A single-key one-time credential is presentable only before consumption")
    func singleKeyOneTimeCredentialPresentation() async throws {
        let secureArea = KeyAttestationTestSecureArea.shared
        let storage = try SwiftDataStorageService(isStoredInMemoryOnly: true)
        let wallet = try makeWallet(storageService: storage, secureAreas: [secureArea])
        let document = try await storeOneTimeSdJwt(in: storage)
        _ = try await wallet.loadDocuments(status: .issued)

        let (before, _) = try await wallet.prepareServiceDataParameters()
        #expect(before.documentData[document.id] == document.data)
        #expect(before.documentKeyIndexes[document.id] == 0)
        #expect(before.docKeyInfos.keys.contains(document.id))
        let service = FaultPresentationService(msg: "No verifier transport needed")
        let session = await wallet.beginPresentation(service: service, sessionTransactionLogger: nil)
        #expect(session.docIdToPresentInfo[document.id]?.docType == document.docType)

        try await session.updateKeyBatchInfoAndDeleteCredentialIfNeeded(presentedIds: [document.id], zkpDocumentIds: nil)
        let consumedBatch = try await secureArea.getKeyBatchInfo(id: document.id)
        #expect(consumedBatch.usedCounts == [1])

        let (after, candidates) = try await wallet.prepareServiceDataParameters()
        #expect(candidates.isEmpty)
        let storedDocuments = try await storage.loadDocuments(status: .issued) ?? []
        #expect(storedDocuments.map(\.id) == [document.id])
        #expect(after.documentData[document.id] == nil)
        #expect(!after.docKeyInfos.keys.contains(document.id))
        let nextSession = await wallet.beginPresentation(service: service, sessionTransactionLogger: nil)
        #expect(nextSession.docIdToPresentInfo.isEmpty)
    }

    @Test("An expired credential in a legacy batch with surplus keys is excluded from transfer")
    func expiredLegacySingleCredentialIsExcluded() async throws {
        let secureArea = KeyAttestationTestSecureArea.shared
        let storage = try SwiftDataStorageService(isStoredInMemoryOnly: true)
        let wallet = try makeWallet(storageService: storage, secureAreas: [secureArea])
        let document = try await storeOneTimeMdoc(in: storage, keyBatchSize: 2)
        _ = try await wallet.loadDocuments(status: .issued)
        let validUntil = try #require(wallet.storage.getDocumentModel(id: document.id)?.validUntil)
        try #require(validUntil < .now)
        // The record is selectable by the storage layer because its credential has not been consumed.
        #expect(try await storage.loadDocument(id: document.id, status: .issued)?.data == document.data)

        let (parameters, _) = try await wallet.prepareServiceDataParameters()

        #expect(parameters.documentData[document.id] == nil)
        #expect(!parameters.docKeyInfos.keys.contains(document.id))
    }

    @Test("Presentation using a supplied service returns an error session when the wallet is empty")
    func suppliedServiceWithoutDocuments() async throws {
        let wallet = try makeWallet()
        let session = await wallet.beginPresentation(
            service: FaultPresentationService(msg: "unused service"),
            sessionTransactionLogger: nil
        )

        #expect(await session.receiveRequest() == nil)
        #expect(session.status == .error)
        #expect(session.uiError?.code == .noDocumentsAvailable)
    }

    #if openid4vp
    @Test("Presentation flow preserves the empty-wallet failure in its session")
    func flowWithoutDocuments() async throws {
        let wallet = try makeWallet()
        let session = await wallet.beginPresentation(flow: .openid4vp(qrCode: Data()))

        #expect(session.presentationService.flow == .other)
        #expect(session.status == .initializing)
        #expect(await session.receiveRequest() == nil)
        #expect(session.status == .error)
        #expect(session.uiError?.code == .noDocumentsAvailable)
    }
    #endif

    @Test("Fault service propagates its configured error from each operation")
    func faultServiceOperations() async throws {
        let service = FaultPresentationService(msg: "service unavailable")
        let keyOptions = KeyOptions(curve: .P256)

        do {
            _ = try await service.startQrEngagement(secureAreaName: nil, keyOptions: keyOptions)
            Issue.record("QR engagement should propagate the configured failure")
        } catch {
            #expect(error.localizedDescription == "service unavailable")
        }
        do {
            _ = try await service.receiveRequest()
            Issue.record("Request reception should propagate the configured failure")
        } catch {
            #expect(error.localizedDescription == "service unavailable")
        }
        do {
            try await service.sendResponse(userAccepted: false, itemsToSend: [:], deviceNameSpacesToSend: nil, onSuccess: nil)
            Issue.record("Sending a response should propagate the configured failure")
        } catch {
            #expect(error.localizedDescription == "service unavailable")
        }
        do {
            try await service.waitForDisconnect()
            Issue.record("Waiting for disconnect should propagate the configured failure")
        } catch {
            #expect(error.localizedDescription == "service unavailable")
        }
    }

    @Test("Reads and resets a wallet log file in the cache directory")
    func readsAndResetsLogFile() throws {
        let wallet = try makeWallet()
        let fileName = "wallet-log-\(UUID().uuidString).txt"
        let fileURL = try #require(try EudiWallet.getLogFileURL(fileName))
        try Data("test log".utf8).write(to: fileURL)

        #expect(try wallet.getLogFileContents(fileName) == "test log")
        try wallet.resetLogFile(fileName)
        #expect(!FileManager.default.fileExists(atPath: fileURL.path))
    }

    @Test("Runs authorized actions directly when authentication is disabled")
    func authorizedActionWithoutAuthentication() async throws {
        var wasDismissed = false
        let result = try await EudiWallet.authorizedAction(
            action: { "action result" },
            disabled: true,
            dismiss: { wasDismissed = true },
            localizedReason: "test authorization",
            authenticationContext: ThreadSafeAuthContext()
        )

        #expect(result == "action result")
        #expect(!wasDismissed)
    }

    @Test("Propagates failures from authorized actions")
    func authorizedActionFailure() async {
        let failure = NSError(domain: "authorized-action", code: 4, userInfo: [NSLocalizedDescriptionKey: "action failed"])
        do {
            _ = try await EudiWallet.authorizedAction(
                action: { throw failure },
                disabled: true,
                dismiss: {},
                localizedReason: "test authorization",
                authenticationContext: ThreadSafeAuthContext()
            )
            Issue.record("The action failure should be propagated")
        } catch {
            #expect((error as NSError).domain == "authorized-action")
        }
    }

    // A single one-time SD-JWT credential that is still valid: the fixture's exp is moved into the future.
    private func storeOneTimeSdJwt(in storage: SwiftDataStorageService) async throws -> WalletStorage.Document {
        let options = CredentialOptions(credentialPolicy: .oneTimeUse, batchSize: 1)
        let keyOptions = KeyOptions(secureAreaName: KeyAttestationTestSecureArea.name)
        let request = try IssueRequest(credentialOptions: options, keyOptions: keyOptions)
        _ = try await request.createKeyBatch()

        let fixture = try #require(Data(name: "sjwt-pid-python", ext: "txt", from: Bundle.module))
        var parts = String(decoding: fixture, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "~")
        var jwt = parts[0].components(separatedBy: ".")
        let payloadData = try #require(Data(base64URLEncoded: jwt[1]))
        var payload = try #require(JSONSerialization.jsonObject(with: payloadData) as? [String: Any])
        payload["exp"] = Int(Date(timeIntervalSinceNow: 3600).timeIntervalSince1970)
        jwt[1] = try JSONSerialization.data(withJSONObject: payload).base64URLEncodedString()
        parts[0] = jwt.joined(separator: ".")
        let docKeyInfo = DocKeyInfo(secureAreaName: request.secureAreaName, batchSize: 1, credentialPolicy: .oneTimeUse)
        let document = WalletStorage.Document(id: request.id, docType: "urn:eudi:pid:1", docDataFormat: .sdjwt, data: Data(parts.joined(separator: "~").utf8),
            docKeyInfo: docKeyInfo.toData(), createdAt: .now, metadata: nil, displayName: nil, status: .issued)
        try await storage.saveDocument(document, batch: [document], allowOverwrite: false)
        return document
    }

    private func storeOneTimeMdoc(in storage: SwiftDataStorageService, keyBatchSize: Int) async throws -> WalletStorage.Document {
        let options = CredentialOptions(credentialPolicy: .oneTimeUse, batchSize: keyBatchSize)
        let keyOptions = KeyOptions(secureAreaName: KeyAttestationTestSecureArea.name)
        let request = try IssueRequest(credentialOptions: options, keyOptions: keyOptions)
        _ = try await request.createKeyBatch()

        let fixture = try #require(Data(name: "mdoc-mdl", ext: "txt", from: Bundle.module))
        let encoded = String(decoding: fixture, as: UTF8.self).filter { !$0.isWhitespace }
        let credential = try #require(Data(base64URLEncoded: encoded))
        let docType = try IssuerSigned(data: Array(credential)).issuerAuth.mso.docType
        let docKeyInfo = DocKeyInfo(secureAreaName: request.secureAreaName, batchSize: 1, credentialPolicy: .oneTimeUse)
        let document = WalletStorage.Document(id: request.id, docType: docType, docDataFormat: .cbor, data: credential,
            docKeyInfo: docKeyInfo.toData(), createdAt: .now, metadata: nil, displayName: nil, status: .issued)
        try await storage.saveDocument(document, batch: [document], allowOverwrite: false)
        return document
    }

    private func makeWallet(
        serviceName: String = "wallet-entry-\(UUID().uuidString)",
        storageService: any DataStorageService = EmptyWalletEntryStorage(),
        secureAreas: [any SecureArea]? = nil
    ) throws -> EudiWallet {
        #if canImport(EudiEtsi1196x2)
        let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
        #else
        let trustConfig = TrustConfiguration(rootIaca: [])
        #endif
        return try EudiWallet(
            eudiWalletConfig: EudiWalletConfiguration(serviceName: serviceName),
            trustConfig: trustConfig,
            storageService: storageService,
            secureAreas: secureAreas
        )
    }
}

private actor EmptyWalletEntryStorage: DataStorageService {
    func loadDocument(id: String, status: DocumentStatus) async throws -> WalletStorage.Document? { nil }
    func loadDocumentMetadata(id: String, status: DocumentStatus) async throws -> DocMetadata? { nil }
    func loadDocuments(status: DocumentStatus) async throws -> [WalletStorage.Document]? { [] }
    func saveDocument(_ document: WalletStorage.Document, batch: [WalletStorage.Document]?, allowOverwrite: Bool) async throws {}
    func deleteDocument(id: String, status: DocumentStatus) async throws {}
    func deleteDocuments(status: DocumentStatus) async throws {}
    func deleteDocumentCredential(id: String, index: Int) async throws {}
}
