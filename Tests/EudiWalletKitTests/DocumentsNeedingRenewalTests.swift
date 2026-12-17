#if openid4vp
import Foundation
import CryptoKit
import Testing
import OpenID4VP
import MdocDataModel18013
import MdocDataTransfer18013
import MdocSecurity18013
import WalletStorage
@testable import EudiWalletKit

@Suite("Documents needing renewal during a presentation", .serialized)
struct DocumentsNeedingRenewalTests {
    private static let vct = "urn:eudi:pid:1"

    @Test("A used-up document is dropped from the presentation data unless the predicate keeps it")
    func keepsUsedUpDocumentOnlyWhenPredicateAgrees() async throws {
        let storage = RenewalTestStorage()
        let wallet = try makeWallet(storage: storage)
        let usedUp = try await makeDocument(policy: .oneTimeUse, used: true)
        await storage.set([usedUp])

        let (dropped, _, droppedIds) = try await wallet.prepareServiceDataParameters(format: nil, keepsDocumentNeedingRenewal: { _ in false })
        #expect(droppedIds.isEmpty)
        #expect(dropped.documentData[usedUp.id] == nil)

        let (kept, _, keptIds) = try await wallet.prepareServiceDataParameters(format: nil, keepsDocumentNeedingRenewal: { _ in true })
        #expect(keptIds == [usedUp.id])
        #expect(kept.documentData[usedUp.id] != nil)
        #expect(kept.documentKeyIndexes[usedUp.id] == nil)
    }

    @Test("The public preparation ignores the predicate, so other callers see the same documents as before")
    func publicPreparationIgnoresPredicate() async throws {
        let storage = RenewalTestStorage()
        let wallet = try makeWallet(storage: storage)
        wallet.keepsDocumentNeedingRenewal = { _ in true }
        let usedUp = try await makeDocument(policy: .oneTimeUse, used: true)
        await storage.set([usedUp])

        let (parameters, _) = try await wallet.prepareServiceDataParameters()
        #expect(parameters.documentData[usedUp.id] == nil)
    }

    @Test("A response that includes a document needing renewal is refused before anything is sent")
    func refusesToSendDocumentNeedingRenewal() async throws {
        let service = RecordingPresentationService()
        let session = PresentationSession(presentationService: service, docIdToPresentInfo: [:], documentKeyIndexes: [:],
            userAuthenticationRequired: false, localAuthenticationContext: ThreadSafeAuthContext())
        session.documentIdsNeedingRenewal = ["expired"]

        await #expect { try await session.sendResponse(userAccepted: true, itemsToSend: ["expired": ["": [RequestItem(elementPath: ["family_name"])]]]) } throws: {
            ($0 as? WalletError)?.code == .documentNeedsRenewal
        }
        #expect(service.sentCount == 0)
        #expect(await session.uiError == nil)

        try await session.sendResponse(userAccepted: false, itemsToSend: ["expired": [:]])
        #expect(service.sentCount == 1)
    }

    @Test("A used-up document is offered, and after renewal the consented items are sent with the new document")
    func renewsAndPresents() async throws {
        let storage = RenewalTestStorage()
        let wallet = try makeWallet(storage: storage)
        wallet.keepsDocumentNeedingRenewal = { _ in true }
        let usedUp = try await makeDocument(policy: .oneTimeUse, used: true)
        await storage.set([usedUp])
        try await wallet.loadAllDocuments()

        let session = await wallet.beginPresentation(flow: .openid4vp(qrCode: Data(Self.requestURL().utf8)))
        let option = try #require(await session.receiveRequest()?.first)
        #expect(Set(option.itemsRequested.keys) == [usedUp.id])
        #expect(session.documentIdsNeedingRenewal == [usedUp.id])
        #expect(await session.disclosedDocumentSets.count == 1)
        await #expect(throws: WalletError.self) {
            try await (session.presentationService as? OpenId4VpService)?.sendResponse(userAccepted: true, itemsToSend: option.itemsRequested,
                authenticationContext: ThreadSafeAuthContext(), requestName: option.requestName, onSuccess: nil)
        }

        let renewed = try await makeDocument(policy: .oneTimeUse, used: false)
        await storage.set([renewed])
        try await wallet.loadAllDocuments()
        let renewedOption = try #require(try await wallet.continuePresentation(session).first)
        #expect(Set(renewedOption.itemsRequested.keys) == [renewed.id])
        #expect(session.documentIdsNeedingRenewal.isEmpty)

        let items: RequestItems = [renewed.id: try #require(option.itemsRequested[usedUp.id])]
        try await session.sendResponse(userAccepted: true, itemsToSend: items, requestName: renewedOption.requestName)
        #expect(await session.status == .responseSent)
        await #expect(throws: WalletError.self) { try await wallet.continuePresentation(session) }
        #expect(session.presentationService.transactionLog.transactionResult == .completed)
    }

    @Test("A used-up batch is kept, although its loaded model has no expiry")
    func keepsUsedUpBatch() async throws {
        let storage = RenewalTestStorage()
        let wallet = try makeWallet(storage: storage)
        let usedUp = try await makeDocument(policy: .oneTimeUse, used: true, batchSize: 2)
        await storage.set([usedUp], usedUp: [usedUp.id])
        try await wallet.loadAllDocuments()

        let (_, _, keptIds) = try await wallet.prepareServiceDataParameters(format: nil, keepsDocumentNeedingRenewal: { _ in true })
        #expect(keptIds == [usedUp.id])
        let (dropped, _) = try await wallet.prepareServiceDataParameters()
        #expect(dropped.documentData[usedUp.id] == nil)
    }

    @Test("An expired document is dropped and can't match a query, also when no models are loaded")
    func dropsExpiredDocumentWithoutLoadedModels() async throws {
        let storage = RenewalTestStorage()
        let wallet = try makeWallet(storage: storage)
        let expired = try await makeDocument(policy: .rotateUse, used: false, expiresIn: -3600)
        await storage.set([expired])

        let (parameters, _) = try await wallet.prepareServiceDataParameters()
        #expect(parameters.documentData[expired.id] == nil)
        #expect(parameters.idsToDocTypes[expired.id] == nil)
        let session = await wallet.beginPresentation(flow: .openid4vp(qrCode: Data(Self.requestURL(claims: []).utf8)))
        #expect(await session.receiveRequest() == nil)
    }

    @Test("The consent options show the renewed document, without reloading the models")
    func refreshesConsentOptions() async throws {
        let (wallet, storage, session, _) = try await receiveWithUsedUpDocument()
        let givenName = try #require(await elements(session).first { $0.elementPath == ["given_name"] })
        givenName.isSelected = false

        let renewed = try await makeDocument(policy: .oneTimeUse, used: false)
        await storage.set([renewed])
        _ = try await wallet.continuePresentation(session)

        #expect(await session.disclosedDocumentSets.flatMap(\.docElements).map(\.docId) == [renewed.id])
        #expect(await elements(session).allSatisfy(\.isSelected))
        #expect(session.docIdToPresentInfo[renewed.id] != nil)
    }

    @Test("Only the wallet that owns the presentation can continue it, and not during another operation")
    func refusesForeignOrOverlappingContinuation() async throws {
        let (wallet, storage, session, usedUp) = try await receiveWithUsedUpDocument()
        let other = try makeWallet(storage: storage)
        other.keepsDocumentNeedingRenewal = { _ in true }
        await #expect(throws: WalletError.self) { try await other.continuePresentation(session) }

        try session.beginOperation()
        await #expect(throws: WalletError.self) { try await wallet.continuePresentation(session) }
        await #expect(throws: WalletError.self) { try await session.sendResponse(userAccepted: false, itemsToSend: [:]) }
        session.endOperation()
        #expect(session.documentIdsNeedingRenewal == [usedUp.id])
        #expect(try await wallet.continuePresentation(session).count == 1)
    }

    @Test("A declined request can't be continued")
    func refusesContinuationAfterDecline() async throws {
        let (wallet, _, session, _) = try await receiveWithUsedUpDocument()
        try await session.sendResponse(userAccepted: false, itemsToSend: [:])
        await #expect(throws: WalletError.self) { try await wallet.continuePresentation(session) }
    }

    @Test("If the renewed document no longer matches, earlier selections can't be sent, but the user can decline")
    func clearsSelectionsWhenRematchFails() async throws {
        let (wallet, storage, session, _) = try await receiveWithUsedUpDocument()
        let service = try #require(session.presentationService as? OpenId4VpService)
        #expect(!service.credentialSelections.isEmpty)
        await storage.set([try await makeDocument(policy: .oneTimeUse, used: false, vct: "urn:other:1")])

        await #expect(throws: WalletError.self) { try await wallet.continuePresentation(session) }
        #expect(service.credentialSelections.isEmpty)
        try await session.sendResponse(userAccepted: false, itemsToSend: [:])
    }

    @Test("If the documents can't be loaded again, earlier selections can't be sent, but the user can decline")
    func clearsSelectionsWhenReloadFails() async throws {
        let (wallet, storage, session, _) = try await receiveWithUsedUpDocument()
        let service = try #require(session.presentationService as? OpenId4VpService)
        await storage.set([])

        await #expect(throws: WalletError.self) { try await wallet.continuePresentation(session) }
        #expect(service.credentialSelections.isEmpty)
        try await session.sendResponse(userAccepted: false, itemsToSend: [:])
    }

    @Test("If the consent options can't be rebuilt, the new matches can't be sent, but the user can try again or decline")
    func clearsSelectionsWhenConsentOptionsFail() async throws {
        let (wallet, storage, session, _) = try await receiveWithUsedUpDocument()
        let service = try #require(session.presentationService as? OpenId4VpService)
        await storage.set([try await makeDocument(policy: .oneTimeUse, used: false)])
        await RenewalTestSecureArea.shared.failKeyBatchRead(after: 2)
        await #expect { try await wallet.continuePresentation(session) } throws: { ($0 as? WalletError)?.code == .noDocumentsAvailable }
        await RenewalTestSecureArea.shared.failKeyBatchRead(after: nil)
        #expect(service.credentialSelections.isEmpty)
        #expect(!session.documentIdsNeedingRenewal.isEmpty)

        #expect(try await wallet.continuePresentation(session).count == 1)
        #expect(session.documentIdsNeedingRenewal.isEmpty)
        try await session.sendResponse(userAccepted: false, itemsToSend: [:])
    }

    @Test("A presentation with no document needing renewal can't be continued")
    func refusesContinuationWithoutRenewal() async throws {
        let storage = RenewalTestStorage()
        let wallet = try makeWallet(storage: storage)
        await storage.set([try await makeDocument(policy: .rotateUse, used: false)])
        try await wallet.loadAllDocuments()
        let session = await wallet.beginPresentation(flow: .openid4vp(qrCode: Data(Self.requestURL().utf8)))
        _ = try #require(await session.receiveRequest())

        await #expect(throws: WalletError.self) { try await wallet.continuePresentation(session) }
    }

    @Test("A key stays unlocked while its credential is unchanged, and is unlocked again when the credential is replaced")
    func resetsUnlockOnlyForReplacedCredential() async throws {
        let storage = RenewalTestStorage()
        let wallet = try makeWallet(storage: storage)
        let valid = try await makeDocument(policy: .rotateUse, used: false)
        await storage.set([valid])
        try await wallet.loadAllDocuments()
        let session = await wallet.beginPresentation(flow: .openid4vp(qrCode: Data(Self.requestURL().utf8)))
        _ = try #require(await session.receiveRequest())
        let service = try #require(session.presentationService as? OpenId4VpService)
        #expect(service.unlockedDocumentIds == [valid.id])

        session.documentIdsNeedingRenewal = ["renewed elsewhere"]
        _ = try await wallet.continuePresentation(session)
        #expect(service.unlockedDocumentIds == [valid.id])

        try await RenewalTestSecureArea.shared.deleteKeyBatch(id: valid.id, startIndex: 0, batchSize: 1)
        try await RenewalTestSecureArea.shared.deleteKeyInfo(id: valid.id)
        await storage.set([try await makeDocument(id: valid.id, policy: .rotateUse, used: false)])
        session.documentIdsNeedingRenewal = ["renewed elsewhere"]
        _ = try await wallet.continuePresentation(session)
        #expect(service.unlockedDocumentIds.isEmpty)
    }

    @Test("A rematch keeps this request's policy and recomputes the warnings of each option")
    func keepsPolicyAndRecomputesWarnings() async throws {
        let (wallet, storage, session, _) = try await receiveWithUsedUpDocument()
        let service = try #require(session.presentationService as? OpenId4VpService)
        service.wrpVerifierPolicy = WrpRegistrationPolicy(sub: "this-verifier", credentials: [])
        let requestWide = PresentationPolicyViolation(reason: .wrprcMissing, message: "request-wide")
        service.wrpVerifierWarnings = ["": [requestWide], "outdated": [requestWide]]
        await wallet.wrpRegistrationValidator.resetValidations()

        await storage.set([try await makeDocument(policy: .oneTimeUse, used: false)])
        let option = try #require(try await wallet.continuePresentation(session).first)
        #expect(await session.wrpVerifierPolicy?.sub == "this-verifier")
        let warnings = try #require(await session.wrpVerifierWarnings)
        #expect(Set(warnings.keys) == ["", try #require(option.requestName)])
        #expect(await session.disclosedDocumentSets.first?.warnings?.count == 1)
    }

    @Test("A document needing renewal is offered for transaction data, which is then bound to the renewed document")
    func offersDocumentForTransactionData() async throws {
        let object: [String: Any] = ["type": QesApprovalRequest.typeIdentifier, "credential_ids": ["pid"],
            "signatureQualifier": "eu_eidas_qes", "numSignatures": 1,
            "documentDigests": [["hash": "YWJj"]], "hashAlgorithmOID": "2.16.840.1.101.3.4.2.1"]
        let transaction = try JSONSerialization.data(withJSONObject: object).base64URLEncodedString()
        let (wallet, storage, session, usedUp) = try await receiveWithUsedUpDocument(transaction: transaction)
        #expect(await session.disclosedDocumentSets.first?.transactionData[usedUp.id]?.map(\.encodedValue) == [transaction])

        let renewed = try await makeDocument(policy: .oneTimeUse, used: false)
        await storage.set([renewed])
        let option = try #require(try await wallet.continuePresentation(session).first)
        #expect(await session.disclosedDocumentSets.first?.transactionData[renewed.id]?.map(\.encodedValue) == [transaction])
        try await session.sendResponse(userAccepted: true, itemsToSend: option.itemsRequested, requestName: option.requestName)
        #expect(await session.status == .responseSent)
    }

    private func receiveWithUsedUpDocument(transaction: String? = nil) async throws -> (EudiWallet, RenewalTestStorage, PresentationSession, WalletStorage.Document) {
        let storage = RenewalTestStorage()
        let wallet = try makeWallet(storage: storage)
        wallet.keepsDocumentNeedingRenewal = { _ in true }
        let usedUp = try await makeDocument(policy: .oneTimeUse, used: true)
        await storage.set([usedUp])
        try await wallet.loadAllDocuments()
        let url = Self.requestURL(claims: ["family_name", "given_name"], transaction: transaction)
        let session = await wallet.beginPresentation(flow: .openid4vp(qrCode: Data(url.utf8)))
        _ = try #require(await session.receiveRequest())
        return (wallet, storage, session, usedUp)
    }

    @MainActor
    private func elements(_ session: PresentationSession) -> [SdJwtElement] {
        session.disclosedDocumentSets.flatMap(\.docElements).compactMap(\.sdJwt).flatMap(\.sdJwtElements)
    }

    private static func requestURL(claims: [String] = ["family_name"], transaction: String? = nil) -> String {
        let claims = claims.isEmpty ? "" : #","claims":["# + claims.map { #"{"path":["\#($0)"]}"# }.joined(separator: ",") + "]"
        var url = URLComponents(string: "openid4vp://authorize")!
        url.queryItems = [
            .init(name: "client_id", value: "redirect_uri:https://example.org/response"),
            .init(name: "response_uri", value: "https://example.org/response"),
            .init(name: "response_type", value: "vp_token"), .init(name: "response_mode", value: "direct_post"),
            .init(name: "nonce", value: "nonce"),
            .init(name: "dcql_query", value: #"{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["\#(vct)"]}\#(claims)}]}"#)
        ]
        if let transaction { url.queryItems?.append(.init(name: "transaction_data", value: #"["\#(transaction)"]"#)) }
        return url.string!
    }

    private func makeWallet(storage: RenewalTestStorage) throws -> EudiWallet {
        SecureAreaRegistry.shared.register(secureArea: RenewalTestSecureArea.shared)
        #if canImport(EudiEtsi1196x2)
        let trust = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
        #else
        let trust = TrustConfiguration(rootIaca: [])
        #endif
        return try EudiWallet(eudiWalletConfig: EudiWalletConfiguration(serviceName: "renewal-\(UUID().uuidString)"), trustConfig: trust,
            storageService: storage, openID4VpConfig: .init(supportedTransactionDataTypes: [.qesApprovalRequest], validateRegistrationCertificate: false), networking: RenewalTestNetwork())
    }

    // A stored PID from the fixture, bound to a key of the test secure area.
    private func makeDocument(id: String = UUID().uuidString, policy: CredentialPolicy, used: Bool, batchSize: Int = 1,
        expiresIn: TimeInterval = 3600, vct: String = Self.vct) async throws -> WalletStorage.Document {
        let area = RenewalTestSecureArea.shared
        let publicKey = try #require(try await area.createKeyBatch(id: id,
            credentialOptions: .init(credentialPolicy: policy, batchSize: batchSize), keyOptions: .init(curve: .P256)).first)
        if used { for index in 0..<batchSize { _ = try await area.updateKeyBatchInfo(id: id, keyIndex: index) } }
        let keyBytes = publicKey.x963Representation
        let jwk = ["kty": "EC", "crv": "P-256",
                   "x": Data(keyBytes.dropFirst().prefix(32)).base64URLEncodedString(),
                   "y": Data(keyBytes.suffix(32)).base64URLEncodedString()]
        let source = try #require(Data(name: "sjwt-pid-python", ext: "txt", from: Bundle.module))
        var parts = String(decoding: source, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "~")
        var jwt = parts[0].components(separatedBy: ".")
        let payloadData = try #require(Data(base64URLEncoded: jwt[1]))
        var payload = try #require(JSONSerialization.jsonObject(with: payloadData) as? [String: Any])
        payload["vct"] = vct
        payload["cnf"] = ["jwk": jwk]
        payload["exp"] = Int(Date(timeIntervalSinceNow: expiresIn).timeIntervalSince1970)
        jwt[1] = try JSONSerialization.data(withJSONObject: payload).base64URLEncodedString()
        parts[0] = jwt.joined(separator: ".")
        let keyInfo = DocKeyInfo(secureAreaName: RenewalTestSecureArea.name, batchSize: batchSize, credentialPolicy: policy).toData()
        return WalletStorage.Document(id: id, docType: vct, docDataFormat: .sdjwt, data: Data(parts.joined(separator: "~").utf8),
            docKeyInfo: keyInfo, createdAt: Date(), metadata: nil, displayName: nil, status: .issued)
    }
}

private actor RenewalTestStorage: DataStorageService {
    private var documents = [WalletStorage.Document]()
    private var usedUp = Set<String>()
    func set(_ documents: [WalletStorage.Document], usedUp: Set<String> = []) { self.documents = documents; self.usedUp = usedUp }
    func loadDocument(id: String, status: DocumentStatus) async throws -> WalletStorage.Document? {
        status == .issued && !usedUp.contains(id) ? documents.first { $0.id == id } : nil
    }
    func loadDocumentMetadata(id: String, status: DocumentStatus) async throws -> DocMetadata? { nil }
    func loadDocuments(status: DocumentStatus) async throws -> [WalletStorage.Document]? { status == .issued ? documents : [] }
    func saveDocument(_ document: WalletStorage.Document, batch: [WalletStorage.Document]?, allowOverwrite: Bool) async throws {}
    func deleteDocument(id: String, status: DocumentStatus) async throws {}
    func deleteDocuments(status: DocumentStatus) async throws {}
    func deleteDocumentCredential(id: String, index: Int) async throws {}
}

private final class RecordingPresentationService: @unchecked Sendable, PresentationService {
    var flow: FlowType = .other
    var transactionLog: TransactionEntry = TransactionLogUtils.createEmptyPresentationLog()
    var transactionLogger: (any TransactionLogger)?
    var zkpDocumentIds: [String]?
    var wrpVerifierPolicy: WrpRegistrationPolicy?
    var wrpVerifierWarnings: [String: [PresentationPolicyViolation]]?
    private(set) var sentCount = 0
    func startQrEngagement(secureAreaName: String?, keyOptions: KeyOptions) async throws -> String { "" }
    func receiveRequest() async throws -> [UserRequestInfo] { [] }
    func sendResponse(userAccepted: Bool, itemsToSend: RequestItems, deviceNameSpacesToSend: RequestDeviceNameSpaces?,
        authenticationContext: ThreadSafeAuthContext, onSuccess: (@Sendable (URL?) -> Void)?) async throws {
        sentCount += 1
    }
    func waitForDisconnect() async throws {}
}

private actor RenewalTestNetwork: NetworkingProtocol {
    func data(from url: URL) async throws -> (Data, URLResponse) { throw URLError(.unsupportedURL) }
    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        (Data("{}".utf8), HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    }
}

private actor RenewalTestSecureArea: SecureArea {
    static let name = "RenewalTest"
    static let supportedEcCurves: [CoseEcCurve] = [.P256]
    static let shared = RenewalTestSecureArea(storage: InMemorySecureKeyStorage())
    private let base: SoftwareSecureArea
    private var keyBatchReadsBeforeFailure: Int?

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
    func failKeyBatchRead(after reads: Int?) { keyBatchReadsBeforeFailure = reads }
    func getKeyBatchInfo(id: String) async throws -> KeyBatchInfo {
        if let reads = keyBatchReadsBeforeFailure {
            keyBatchReadsBeforeFailure = reads - 1
            if reads == 0 { throw WalletError(description: "Key batch info is unavailable", code: .internalError) }
        }
        return try await base.getKeyBatchInfo(id: id)
    }
}
#endif
