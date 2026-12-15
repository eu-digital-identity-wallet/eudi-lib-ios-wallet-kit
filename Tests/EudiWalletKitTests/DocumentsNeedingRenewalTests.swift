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

        let session = await wallet.beginPresentation(flow: .openid4vp(qrCode: Data(Self.requestURL.utf8)))
        let option = try #require(await session.receiveRequest()?.first)
        #expect(Set(option.itemsRequested.keys) == [usedUp.id])
        #expect(session.documentIdsNeedingRenewal == [usedUp.id])
        #expect(await session.disclosedDocumentSets.count == 1)

        let renewed = try await makeDocument(policy: .oneTimeUse, used: false)
        await storage.set([renewed])
        try await wallet.loadAllDocuments()
        let renewedOption = try #require(try await wallet.continuePresentation(session).first)
        #expect(Set(renewedOption.itemsRequested.keys) == [renewed.id])
        #expect(session.documentIdsNeedingRenewal.isEmpty)

        let items: RequestItems = [renewed.id: try #require(option.itemsRequested[usedUp.id])]
        try await session.sendResponse(userAccepted: true, itemsToSend: items, requestName: renewedOption.requestName)
        #expect(await session.status == .responseSent)
    }

    private static var requestURL: String {
        var url = URLComponents(string: "openid4vp://authorize")!
        url.queryItems = [
            .init(name: "client_id", value: "redirect_uri:https://example.org/response"),
            .init(name: "response_uri", value: "https://example.org/response"),
            .init(name: "response_type", value: "vp_token"), .init(name: "response_mode", value: "direct_post"),
            .init(name: "nonce", value: "nonce"),
            .init(name: "dcql_query", value: #"{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["\#(vct)"]},"claims":[{"path":["family_name"]}]}]}"#)
        ]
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
            storageService: storage, openID4VpConfig: .init(validateRegistrationCertificate: false), networking: RenewalTestNetwork())
    }

    // A stored single-credential PID from the fixture, bound to a key of the test secure area.
    private func makeDocument(policy: CredentialPolicy, used: Bool) async throws -> WalletStorage.Document {
        let id = UUID().uuidString
        let area = RenewalTestSecureArea.shared
        let publicKey = try #require(try await area.createKeyBatch(id: id,
            credentialOptions: .init(credentialPolicy: policy, batchSize: 1), keyOptions: .init(curve: .P256)).first)
        if used { _ = try await area.updateKeyBatchInfo(id: id, keyIndex: 0) }
        let keyBytes = publicKey.x963Representation
        let jwk = ["kty": "EC", "crv": "P-256",
                   "x": Data(keyBytes.dropFirst().prefix(32)).base64URLEncodedString(),
                   "y": Data(keyBytes.suffix(32)).base64URLEncodedString()]
        let source = try #require(Data(name: "sjwt-pid-python", ext: "txt", from: Bundle.module))
        var parts = String(decoding: source, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "~")
        var jwt = parts[0].components(separatedBy: ".")
        let payloadData = try #require(Data(base64URLEncoded: jwt[1]))
        var payload = try #require(JSONSerialization.jsonObject(with: payloadData) as? [String: Any])
        payload["vct"] = Self.vct
        payload["cnf"] = ["jwk": jwk]
        payload["exp"] = Int(Date(timeIntervalSinceNow: 3600).timeIntervalSince1970)
        jwt[1] = try JSONSerialization.data(withJSONObject: payload).base64URLEncodedString()
        parts[0] = jwt.joined(separator: ".")
        let keyInfo = DocKeyInfo(secureAreaName: RenewalTestSecureArea.name, batchSize: 1, credentialPolicy: policy).toData()
        return WalletStorage.Document(id: id, docType: Self.vct, docDataFormat: .sdjwt, data: Data(parts.joined(separator: "~").utf8),
            docKeyInfo: keyInfo, createdAt: Date(), metadata: nil, displayName: nil, status: .issued)
    }
}

private actor RenewalTestStorage: DataStorageService {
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
