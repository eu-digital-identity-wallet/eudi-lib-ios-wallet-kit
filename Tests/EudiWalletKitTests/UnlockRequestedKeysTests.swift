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

#if openid4vp
import Foundation
import CryptoKit
import Testing
import OpenID4VP
import MdocDataModel18013
import MdocDataTransfer18013
import MdocSecurity18013
import protocol OpenID4VP.Networking
@testable import EudiWalletKit

@Suite("Unlock of requested keys")
struct UnlockRequestedKeysTests {
    private static let requestedVct = "urn:eudi:pid:1"
    private static let otherVct = "urn:example:other:1"

    @Test("OpenID4VP unlocks only the documents that the request can use")
    func unlocksOnlyRequestedDocuments() async throws {
        let area = UnlockRecordingSecureArea.shared
        SecureAreaRegistry.shared.register(secureArea: area)
        let requested = UUID().uuidString, other = UUID().uuidString
        let service = try await makeService(documents: [requested: Self.requestedVct, other: Self.otherVct], area: area)

        _ = try await service.startQrEngagement(secureAreaName: nil, keyOptions: KeyOptions(curve: .P256))
        #expect(await area.unlocked(requested, other).isEmpty)

        let option = try #require(try await service.receiveRequest().first)
        #expect(Set(option.itemsRequested.keys) == [requested])
        #expect(await area.unlocked(requested, other) == [requested])

        try await service.sendResponse(userAccepted: true, itemsToSend: option.itemsRequested,
            authenticationContext: ThreadSafeAuthContext(), requestName: option.requestName, onSuccess: nil)
        #expect(await area.unlocked(requested, other) == [requested])
        #expect(await area.signatureUnlockData[requested] == [Data(requested.utf8)])
        #expect(await area.signatureUnlockData[other] == nil)
    }

    @Test("Each OpenID4VP request unlocks the keys one time")
    func unlocksOneTimeForEachRequest() async throws {
        let area = UnlockRecordingSecureArea.shared
        SecureAreaRegistry.shared.register(secureArea: area)
        let requested = UUID().uuidString
        let service = try await makeService(documents: [requested: Self.requestedVct], area: area)

        _ = try await service.receiveRequest()
        #expect(await area.unlocked(requested) == [requested])
        _ = try await service.receiveRequest()
        #expect(await area.unlocked(requested) == [requested, requested])
    }

    @Test("OpenID4VP unlocks the requested documents of one secure area in one call, with the key indexes")
    func unlocksRequestedDocumentsInOneCall() async throws {
        let area = BatchUnlockRecordingSecureArea.shared
        SecureAreaRegistry.shared.register(secureArea: area)
        let first = UUID().uuidString, second = UUID().uuidString, other = UUID().uuidString
        let service = try await makeService(documents: [first: Self.requestedVct, second: Self.requestedVct, other: Self.otherVct], area: area)

        let options = try await service.receiveRequest()
        #expect(Set(options.flatMap(\.itemsRequested.keys)) == [first, second])
        #expect(await area.unlockCalls(with: first, second, other) == [[first: 0, second: 0]])
        #expect(service.unlockData == [first: Data("token".utf8), second: Data("token".utf8)])
    }

    @Test("BLE unlocks only the documents that have a requested document type, one time for each request")
    func bleUnlocksOnlyRequestedDocumentTypes() async throws {
        let area = UnlockRecordingSecureArea.shared
        SecureAreaRegistry.shared.register(secureArea: area)
        let id = UUID().uuidString, docType = "org.iso.18013.5.1.mDL"
        _ = try await area.createKeyBatch(id: id, credentialOptions: .init(credentialPolicy: .rotateUse, batchSize: 1), keyOptions: .init(curve: .P256))
        let resource = try #require(Bundle.module.url(forResource: "mdoc-mdl", withExtension: "txt"))
        let encoded = try String(contentsOf: resource, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let document = try #require(Data(base64URLEncoded: encoded))
        #if canImport(EudiEtsi1196x2)
        let trust = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
        #else
        let trust = TrustConfiguration(rootIaca: [])
        #endif
        let keyInfo = DocKeyInfo(secureAreaName: UnlockRecordingSecureArea.name, batchSize: 1, credentialPolicy: .rotateUse).toData()
        let parameters = InitializeTransferData(dataFormats: [id: DocDataFormat.cbor.rawValue], documentData: [id: document],
            documentKeyIndexes: [id: 0], docMetadata: [:], docDisplayNames: [:], docKeyInfos: [id: keyInfo],
            trustValidator: trust.accessTrustManager, deviceAuthMethod: "deviceSignature", idsToDocTypes: [id: docType],
            hashingAlgs: [:], bleTransferMode: .server)
        let service = try await BlePresentationService(parameters: parameters, authenticationContext: ThreadSafeAuthContext(),
            transportFactory: UnlockTestBleTransportFactory())

        // On iOS, the device engagement waits for this signal.
        service.didPoweredOn(isPeripheralManager: true)
        try await service.performDeviceEngagement(secureArea: SoftwareSecureArea.create(storage: InMemorySecureKeyStorage()), keyOptions: KeyOptions(curve: .P256))
        #expect(await area.unlocked(id).isEmpty)

        try await service.unlockKeys(docTypes: ["org.example.other"])
        #expect(await area.unlocked(id).isEmpty)

        try await service.unlockKeys(docTypes: [docType])
        #expect(await area.unlocked(id) == [id])
        #expect(service.unlockData[id] == Data(id.utf8))

        try await service.unlockKeys(docTypes: [docType])
        #expect(await area.unlocked(id) == [id, id])
    }

    private func makeService(documents: [String: String], area: any SecureArea) async throws -> OpenId4VpService {
        var credentials = [String: Data]()
        for (id, vct) in documents { credentials[id] = try await makeCredential(id: id, vct: vct, area: area) }
        var url = URLComponents(string: "openid4vp://authorize")!
        url.queryItems = [
            .init(name: "client_id", value: "redirect_uri:https://example.org/response"),
            .init(name: "response_uri", value: "https://example.org/response"),
            .init(name: "response_type", value: "vp_token"), .init(name: "response_mode", value: "direct_post"),
            .init(name: "nonce", value: "nonce"),
            .init(name: "dcql_query", value: #"{"credentials":[{"id":"pid","format":"dc+sd-jwt","meta":{"vct_values":["\#(Self.requestedVct)"]},"claims":[{"path":["family_name"]}]}]}"#)
        ]
        #if canImport(EudiEtsi1196x2)
        let trust = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
        #else
        let trust = TrustConfiguration(rootIaca: [])
        #endif
        let keyInfo = DocKeyInfo(secureAreaName: type(of: area).name, batchSize: 1, credentialPolicy: .rotateUse).toData()
        let parameters = InitializeTransferData(dataFormats: documents.mapValues { _ in DocDataFormat.sdjwt.rawValue }, documentData: credentials,
            documentKeyIndexes: documents.mapValues { _ in 0 }, docMetadata: [:], docDisplayNames: [:],
            docKeyInfos: documents.mapValues { _ in keyInfo },
            trustValidator: trust.accessTrustManager, deviceAuthMethod: "deviceSignature", idsToDocTypes: documents,
            hashingAlgs: documents.mapValues { _ in "sha-256" }, bleTransferMode: .server)
        return try await OpenId4VpService(parameters: parameters, qrCode: Data(url.string!.utf8),
            openID4VpConfig: .init(validateRegistrationCertificate: false),
            networking: UnlockTestNetwork(), trustConfig: trust, wrpRegistrationValidator: .init(trustConfig: trust))
    }

    // A stored credential from the fixture, bound to a key of the test secure area.
    private func makeCredential(id: String, vct: String, area: any SecureArea) async throws -> Data {
        let publicKey = try #require(try await area.createKeyBatch(id: id,
            credentialOptions: .init(credentialPolicy: .rotateUse, batchSize: 1), keyOptions: .init(curve: .P256)).first)
        let keyBytes = publicKey.x963Representation
        let jwk = ["kty": "EC", "crv": "P-256",
                   "x": Data(keyBytes.dropFirst().prefix(32)).base64URLEncodedString(),
                   "y": Data(keyBytes.suffix(32)).base64URLEncodedString()]
        let source = try #require(Data(name: "sjwt-pid-python", ext: "txt", from: Bundle.module))
        var parts = String(decoding: source, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            .components(separatedBy: "~")
        var jwt = parts[0].components(separatedBy: ".")
        let payloadData = try #require(Data(base64URLEncoded: jwt[1]))
        var payload = try #require(JSONSerialization.jsonObject(with: payloadData) as? [String: Any])
        payload["vct"] = vct
        payload["cnf"] = ["jwk": jwk]
        jwt[1] = try JSONSerialization.data(withJSONObject: payload).base64URLEncodedString()
        parts[0] = jwt.joined(separator: ".")
        return Data(parts.joined(separator: "~").utf8)
    }
}

/// Records each unlock and the unlock data that each signature gets.
private actor UnlockRecordingSecureArea: SecureArea {
    static let name = "UnlockRecordingTest"
    static let supportedEcCurves: [CoseEcCurve] = [.P256]
    static let shared = UnlockRecordingSecureArea(storage: InMemorySecureKeyStorage())
    private let base: SoftwareSecureArea
    private var unlockedIds = [String]()
    private(set) var signatureUnlockData = [String: [Data?]]()

    init(storage: any SecureKeyStorage) { base = .create(storage: storage) }
    nonisolated static func create(storage: any SecureKeyStorage) -> Self { .init(storage: storage) }

    func unlocked(_ ids: String...) -> [String] { unlockedIds.filter(ids.contains) }

    func unlockKey(id: String) async throws -> Data? {
        unlockedIds.append(id)
        return Data(id.utf8)
    }
    func createKeyBatch(id: String, credentialOptions: CredentialOptions, keyOptions: KeyOptions?) async throws -> [CoseKey] {
        try await base.createKeyBatch(id: id, credentialOptions: credentialOptions, keyOptions: keyOptions)
    }
    func getPublicKey(id: String, index: Int, curve: CoseEcCurve) async throws -> CoseKey { try await base.getPublicKey(id: id, index: index, curve: curve) }
    func deleteKeyBatch(id: String, startIndex: Int, batchSize: Int) async throws { try await base.deleteKeyBatch(id: id, startIndex: startIndex, batchSize: batchSize) }
    func deleteKeyInfo(id: String) async throws { try await base.deleteKeyInfo(id: id) }
    func signature(id: String, index: Int, algorithm: SigningAlgorithm, dataToSign: Data, unlockData: Data?, authenticationContext: ThreadSafeAuthContext) async throws -> Data {
        signatureUnlockData[id, default: []].append(unlockData)
        return try await base.signature(id: id, index: index, algorithm: algorithm, dataToSign: dataToSign, unlockData: unlockData, authenticationContext: authenticationContext)
    }
    func keyAgreement(id: String, index: Int, publicKey: CoseKey, unlockData: Data?, authenticationContext: ThreadSafeAuthContext) async throws -> SharedSecret {
        try await base.keyAgreement(id: id, index: index, publicKey: publicKey, unlockData: unlockData, authenticationContext: authenticationContext)
    }
    func getStorage() async -> any SecureKeyStorage { await base.getStorage() }
}

private actor UnlockTestNetwork: Networking {
    func data(from url: URL) async throws -> (Data, URLResponse) { throw URLError(.unsupportedURL) }
    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        (Data("{}".utf8), HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    }
}

private final class UnlockTestBleTransport: MdocBleTransport {
    var delegate: (any MdocOfflineDelegate)?
    let isBlePoweredOn = true
    let isAuthorized = true
    let supportsL2cap = false
    init() {}
    func startBleAdvertising() {}
    func stopBleAdvertising() {}
    func stop() {}
    func sendData(_ data: Data) {}
}

private struct UnlockTestBleTransportFactory: BleTransportFactory {
    func createServer() -> any MdocBleTransport { UnlockTestBleTransport() }
    func createClient() -> any MdocBleTransport { UnlockTestBleTransport() }
}

/// Records each call that unlocks several key batches.
private actor BatchUnlockRecordingSecureArea: SecureArea {
    static let name = "BatchUnlockRecordingTest"
    static let supportedEcCurves: [CoseEcCurve] = [.P256]
    static let shared = BatchUnlockRecordingSecureArea(storage: InMemorySecureKeyStorage())
    private let base: SoftwareSecureArea
    private var calls = [[String: Int]]()

    init(storage: any SecureKeyStorage) { base = .create(storage: storage) }
    nonisolated static func create(storage: any SecureKeyStorage) -> Self { .init(storage: storage) }

    func unlockCalls(with ids: String...) -> [[String: Int]] { calls.filter { !Set($0.keys).isDisjoint(with: ids) } }

    func unlockKeys(keyIndexes: [String: Int]) async throws -> [String: Data] {
        calls.append(keyIndexes)
        return keyIndexes.mapValues { _ in Data("token".utf8) }
    }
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
#endif
