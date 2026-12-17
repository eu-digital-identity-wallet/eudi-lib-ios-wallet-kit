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

import CryptoKit
import Foundation
import JSONWebSignature
import MdocDataTransfer18013
import MdocSecurity18013
import MdocDataModel18013
#if openid4vp
import OpenID4VP
#endif
import StatiumSwift
import SwiftASN1
import SwiftCBOR
import Testing
import X509
@testable import EudiWalletKit

struct StatusListTokenSignatureVerifierTests {
    #if canImport(EudiEtsi1196x2)
    @Test("A status signer trusted only for its owner succeeds; WRPAC trust does not suffice",
          arguments: [EtsiContextType.pidStatus, .mdlStatus, .qeaaStatus, .pubEaaStatus, .wrprcStatus])
    func statusOwnerTrust(context: EtsiContextType) async throws {
        let fixture = try fixture()
        let unsigned = try token(algorithm: "ES256", certificates: [fixture.certificate.base64EncodedString()])
        let parts = String(decoding: unsigned, as: UTF8.self).split(separator: ".", omittingEmptySubsequences: false)
        let signature = try fixture.key.signature(for: Data("\(parts[0]).\(parts[1])".utf8)).rawRepresentation
        let signed = try token(algorithm: "ES256", certificates: [fixture.certificate.base64EncodedString()], signature: signature)
        let owner: StatusListOwner = context == .wrprcStatus ? .registrationCertificate : .credential(docType: "custom")
        let config = TrustConfiguration(trustSource: .staticList(.init(
            anchorsPerContext: [context: [fixture.certificate]], method: .directTrust,
            contextTypeMappings: ["custom": context], revocationPolicy: .disabled)))
        try await StatusListTokenSignatureVerifier(trustConfig: config, owner: owner)
            .verify(statusListToken: signed, format: .jwt, at: Date())
        let wrong = TrustConfiguration(trustSource: .staticList(.init(
            anchorsPerContext: [.wrpac: [fixture.certificate]], method: .directTrust,
            contextTypeMappings: ["custom": context], revocationPolicy: .disabled)))
        await #expect(throws: (any Error).self) {
            try await StatusListTokenSignatureVerifier(trustConfig: wrong, owner: owner)
                .verify(statusListToken: signed, format: .jwt, at: Date())
        }
        for missingOwner in [nil, StatusListOwner.credential(docType: "unknown")] {
            await #expect(throws: (any Error).self) {
                try await StatusListTokenSignatureVerifier(trustConfig: config, owner: missingOwner)
                    .verify(statusListToken: signed, format: .jwt, at: Date())
            }
        }
    }
    #endif

    private func configuration(_ policy: TrustPolicy, anchors: [Data] = [], wrprcPolicy: TrustPolicy = .enforce) -> TrustConfiguration {
        #if canImport(EudiEtsi1196x2)
        TrustConfiguration(trustSource: .staticList(.init(rootCertificates: anchors, method: .directTrust)), statusTrustPolicy: policy, wrprcVpTrustPolicy: wrprcPolicy, wrprcVciTrustPolicy: wrprcPolicy)
        #else
        TrustConfiguration(rootIaca: anchors.map { [$0] }, statusTrustPolicy: policy, wrprcVpTrustPolicy: wrprcPolicy, wrprcVciTrustPolicy: wrprcPolicy)
        #endif
    }

    private func fixture() throws -> (key: P256.Signing.PrivateKey, certificate: Data) {
        let key = P256.Signing.PrivateKey()
        let name = try DistinguishedName { CommonName("Status signature test") }
        let now = Date()
        let certificate = try Certificate(
            version: .v3, serialNumber: .init(bytes: [1]), publicKey: .init(key.publicKey),
            notValidBefore: now.addingTimeInterval(-3600), notValidAfter: now.addingTimeInterval(86400),
            issuer: name, subject: name, signatureAlgorithm: .ecdsaWithSHA256,
            extensions: Certificate.Extensions {
                Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
                KeyUsage(digitalSignature: true, keyCertSign: true)
            },
            issuerPrivateKey: .init(key)
        )
        var serializer = DER.Serializer()
        try serializer.serialize(certificate)
        return (key, Data(serializer.serializedBytes))
    }

    private func token(algorithm: String?, certificates: [String]?, payload: Data = Data("{}".utf8), signature: Data = Data(), type: String = "statuslist+jwt") throws -> Data {
        var header: [String: Any] = ["typ": type]
        if let algorithm { header["alg"] = algorithm }
        if let certificates { header["x5c"] = certificates }
        let encodedHeader = try JSONSerialization.data(withJSONObject: header, options: .sortedKeys)
        return Data("\(base64URL(encodedHeader)).\(base64URL(payload)).\(base64URL(signature))".utf8)
    }

    private func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    @Test("Unsigned JWTs fail even with an accepted certificate", arguments: [TrustPolicy.enforce, .warning])
    func rejectsNone(policy: TrustPolicy) async throws {
        let fixture = try fixture()
        let token = try token(algorithm: "none", certificates: [fixture.certificate.base64EncodedString()])
        let verifier = StatusListTokenSignatureVerifier(trustConfig: configuration(policy, anchors: [fixture.certificate]), owner: .credential(docType: "urn:eudi:pid:1"))
        await #expect(throws: (any Error).self) {
            try await verifier.verify(statusListToken: token, format: .jwt, at: Date())
        }
    }

    @Test("Missing, symmetric and unsupported algorithms fail under both policies", arguments: [TrustPolicy.enforce, .warning])
    func rejectsAlgorithms(policy: TrustPolicy) async throws {
        let fixture = try fixture()
        for algorithm in [nil, "HS256", "HS384", "HS512", "invalid", "unknown", "NONE"] as [String?] {
            let token = try token(algorithm: algorithm, certificates: [fixture.certificate.base64EncodedString()], signature: Data([1]))
            let verifier = StatusListTokenSignatureVerifier(trustConfig: configuration(policy, anchors: [fixture.certificate]), owner: .credential(docType: "urn:eudi:pid:1"))
            await #expect(throws: (any Error).self) {
                try await verifier.verify(statusListToken: token, format: .jwt, at: Date())
            }
        }
    }

    @Test("Missing and malformed certificates remain fatal", arguments: [TrustPolicy.enforce, .warning])
    func rejectsCertificates(policy: TrustPolicy) async throws {
        for certificates in [nil, [], ["bad certificate"]] as [[String]?] {
            let token = try token(algorithm: "ES256", certificates: certificates, signature: Data([1]))
            let verifier = StatusListTokenSignatureVerifier(trustConfig: configuration(policy), owner: .credential(docType: "urn:eudi:pid:1"))
            await #expect(throws: (any Error).self) {
                try await verifier.verify(statusListToken: token, format: .jwt, at: Date())
            }
        }
    }

    @Test("Signed status lists retain indexed status and chain-warning behavior")
    func signedStatusList() async throws {
        let fixture = try fixture()
        let url = try #require(URL(string: "https://status.example/list"))
        let now = Date()
        // zlib-compressed one-bit list: index 0 valid, index 1 invalid.
        let payload = try JSONSerialization.data(withJSONObject: [
            "sub": url.absoluteString, "iat": floor(now.timeIntervalSince1970),
            "exp": floor(now.timeIntervalSince1970) + 3600,
            "status_list": ["bits": 1, "lst": "eJxjAgAAAwAD"]
        ])
        let unsigned = try token(algorithm: "ES256", certificates: [fixture.certificate.base64EncodedString()], payload: payload)
        let signingInput = Data(unsigned.dropLast())
        let signature = try fixture.key.signature(for: signingInput).rawRepresentation
        let signed = try token(algorithm: "ES256", certificates: [fixture.certificate.base64EncodedString()], payload: payload, signature: signature)
        let trusted = configuration(.enforce, anchors: [fixture.certificate])
        #if !canImport(EudiEtsi1196x2)
        // A trusted status signer must not also qualify as an mdoc reader.
        let readerTrust = await trusted.accessTrustManager.validateCertTrustPath(chain: [fixture.certificate])
        #expect(!readerTrust.0)
        #expect(readerTrust.1?.contains("mdlReaderAuth") == true)
        #endif
        try await StatusListTokenSignatureVerifier(trustConfig: trusted, owner: .credential(docType: "urn:eudi:pid:1")).verify(statusListToken: signed, format: .jwt, at: now)
        let warningVerifier = StatusListTokenSignatureVerifier(trustConfig: configuration(.warning), owner: .credential(docType: "urn:eudi:pid:1"))
        try await warningVerifier.verify(statusListToken: signed, format: .jwt, at: now)
        await #expect(throws: (any Error).self) {
            try await StatusListTokenSignatureVerifier(trustConfig: configuration(.enforce), owner: .credential(docType: "urn:eudi:pid:1")).verify(statusListToken: signed, format: .jwt, at: now)
        }
        for policy in [TrustPolicy.enforce, .warning] {
            let verifier = StatusListTokenSignatureVerifier(trustConfig: configuration(policy, anchors: [fixture.certificate]), owner: .credential(docType: "urn:eudi:pid:1"))
            let badSignature = try token(algorithm: "ES256", certificates: [fixture.certificate.base64EncodedString()], payload: payload, signature: Data(repeating: 0, count: 64))
            await #expect(throws: (any Error).self) {
                try await verifier.verify(statusListToken: badSignature, format: .jwt, at: now)
            }
            let emptySignature = try token(algorithm: "ES256", certificates: [fixture.certificate.base64EncodedString()], payload: payload)
            await #expect(throws: (any Error).self) {
                try await verifier.verify(statusListToken: emptySignature, format: .jwt, at: now)
            }
        }
        let fetcher = StatusListTokenFetcher(networkingService: StubNetworking(data: signed), verifier: warningVerifier, dateProvider: { now })
        let result = await GetStatus().getStatus(index: 0, url: url, fetchClaims: fetcher.getStatusClaims, clockSkew: 0)
        switch result {
        case .success(let status): #expect(status == .valid)
        case .failure(let error): Issue.record("Valid signed status list failed: \(error)")
        }
        let unsignedToken = try token(algorithm: "none", certificates: [fixture.certificate.base64EncodedString()], payload: payload)
        let unsignedFetcher = StatusListTokenFetcher(networkingService: StubNetworking(data: unsignedToken), verifier: warningVerifier, dateProvider: { now })
        let unsignedResult = await GetStatus().getStatus(index: 0, url: url, fetchClaims: unsignedFetcher.getStatusClaims, clockSkew: 0)
        if case .success = unsignedResult { Issue.record("Unsigned token returned a credential status") }
    }


    private func signedToken(key: P256.Signing.PrivateKey, certificate: Data, payload: Data, type: String = "statuslist+jwt") throws -> Data {
        let unsigned = try token(algorithm: "ES256", certificates: [certificate.base64EncodedString()], payload: payload, type: type)
        let signature = try key.signature(for: Data(unsigned.dropLast())).rawRepresentation
        return try token(algorithm: "ES256", certificates: [certificate.base64EncodedString()], payload: payload, signature: signature, type: type)
    }

    @Test("Status token trust errors survive Statium's string conversion")
    func statusServiceTrustFailure() async throws {
        let signer = try fixture()
        let now = Date()
        let payload = try JSONSerialization.data(withJSONObject: [
            "sub": "https://status.example/list", "iat": floor(now.timeIntervalSince1970),
            "status_list": ["bits": 1, "lst": "eJxjAgAAAwAD"]
        ])
        let signed = try signedToken(key: signer.key, certificate: signer.certificate, payload: payload)
        let reference = MdocDataModel18013.StatusList(idx: 0, uri: "https://status.example/list")
        let service = DocumentStatusService(statusList: reference, trustConfig: configuration(.enforce), owner: .credential(docType: "urn:eudi:pid:1"))
        do {
            _ = try await service.getStatus(networkingService: StubNetworking(data: signed))
            Issue.record("Untrusted token returned status bits")
        } catch let error as WalletError {
            #expect(error.code == .trustError)
            #expect((error.innerError as? WalletError)?.code == .trustError)
        }
        let warningService = DocumentStatusService(statusList: reference, trustConfig: configuration(.warning), owner: .credential(docType: "urn:eudi:pid:1"))
        let status = try await warningService.getStatus(networkingService: StubNetworking(data: signed))
        #expect(status == .valid)
        // The public getStatus() fetches with the networking service passed at init.
        let injectedService = DocumentStatusService(statusList: reference, trustConfig: configuration(.warning), owner: .credential(docType: "urn:eudi:pid:1"), networkingService: StubNetworking(data: signed))
        #expect(try await injectedService.getStatus() == .valid)
    }

    #if openid4vci || openid4vp
    @Test("WRPRC status trust failures block the configured flow under enforcement", arguments: [TrustPolicy.enforce, .warning], [false, true])
    func registrationStatusTrustFailure(wrprcPolicy: TrustPolicy, encoded: Bool) async throws {
        try await checkRegistration(networkFailure: false, wrprcPolicy: wrprcPolicy, encoded: encoded)
    }

    @Test("Network failures remain retrieval warnings under enforcement")
    func registrationNetworkFailure() async throws {
        try await checkRegistration(networkFailure: true, wrprcPolicy: .enforce)
    }

    private func checkRegistration(networkFailure: Bool, wrprcPolicy: TrustPolicy, encoded: Bool = false) async throws {
        let registrationSigner = try fixture()
        let statusSigner = try fixture()
        let trustConfig = configuration(.enforce, anchors: [registrationSigner.certificate], wrprcPolicy: wrprcPolicy)
        let statusPayload = try JSONSerialization.data(withJSONObject: [
            "sub": "https://status.example/list", "iat": floor(Date().timeIntervalSince1970),
            "status_list": ["bits": 1, "lst": "eJxjAgAAAwAD"]
        ])
        let statusToken = try signedToken(key: statusSigner.key, certificate: statusSigner.certificate, payload: statusPayload)
        let payload = try JSONSerialization.data(withJSONObject: [
            "sub": "registered-party", "credentials": [], "srv_description": [],
            "status": ["status_list": ["idx": 0, "uri": "https://status.example/list"]]
        ])
        let wrprc = try signedToken(key: registrationSigner.key, certificate: registrationSigner.certificate, payload: payload, type: WRPRC_JWT_TYPE)
        let serializedCertificate = encoded ? base64URL(wrprc) : String(decoding: wrprc, as: UTF8.self)
        let statusCheck: WrprcStatusCheck = { reference, config in
            let service = DocumentStatusService(statusList: reference, trustConfig: config, owner: .credential(docType: "urn:eudi:pid:1"))
            return try await service.getStatus(networkingService: StubNetworking(data: statusToken, fails: networkFailure))
        }
        let expectedReason: RegistrationFailureReason = networkFailure ? .statusRetrievalFailed : .statusTrustError
        let shouldBlock = !networkFailure && wrprcPolicy == .enforce

        #if openid4vci
        let issuer = WrpVciRegistrationValidator(trustConfig: trustConfig, statusCheck: statusCheck)
        let issuance = await issuer.validateCertificate(wrpac: registrationSigner.certificate.base64EncodedString(), wrprc: serializedCertificate, offeredConfigurations: [:])
        #expect(await issuer.wrpVciRegistrationPolicy?.sub == "registered-party")
        let issuanceWarnings = await issuer.wrpVciWarnings[""] ?? []
        #expect(issuanceWarnings.contains { $0.reason == expectedReason })
        #expect(!issuanceWarnings.contains { $0.reason == .trustError })
        #expect(!issuanceWarnings.contains { $0.reason == .statusRevoked })
        switch issuance {
        case .notGranted: #expect(shouldBlock)
        case .granted: #expect(!shouldBlock)
        }
        #endif

        #if openid4vp
        let verifier = WrpVpRegistrationValidator(trustConfig: trustConfig, dcqlQueryable: DefaultDcqlQueryable(credentials: ["credential": ("pid", .cbor)], claimPaths: ["credential": []]), statusCheck: statusCheck)
        let dcql = try JSONDecoder().decode(DCQL.self, from: Data("{\"credentials\":[{\"id\":\"pid\",\"format\":\"mso_mdoc\",\"meta\":{\"doctype_value\":\"pid\"}}]}".utf8))
        let accessCertificate = try Certificate(derEncoded: Array(registrationSigner.certificate))
        let presentation = await verifier.validateCertificate(wrpac: accessCertificate, wrprc: serializedCertificate, dcql: dcql)
        #expect(await verifier.wrpVpRegistrationPolicy?.sub == "registered-party")
        let presentationWarnings = await verifier.wrpVpWarnings[""] ?? []
        #expect(presentationWarnings.contains { $0.reason == PresentationFailureReason(registrationReason: expectedReason) })
        #expect(!presentationWarnings.contains { $0.reason == .trustError })
        switch presentation {
        case .notGranted: #expect(shouldBlock)
        case .granted: #expect(!shouldBlock)
        }
        #endif
    }
    #endif

    #if !openid4vp
    @Test("BLE registration scope warnings are grouped by credential selection")
    func proximityRegistrationWarningGroups() async throws {
        let signer = try fixture()
        let trust = configuration(.warning, anchors: [signer.certificate], wrprcPolicy: .warning)
        let validator = WrpVpRegistrationValidator(trustConfig: trust)
        let payload = Data(#"{"sub":"registered-party","credentials":[],"srv_description":[]}"#.utf8)
        let registration = try signedToken(key: signer.key, certificate: signer.certificate, payload: payload, type: WRPRC_JWT_TYPE)
        let fixture = try #require(Data(name: "mdoc-mdl", ext: "txt", from: Bundle.module))
        let encoded = String(decoding: fixture, as: UTF8.self).filter { !$0.isWhitespace }
        let document = try IssuerSigned(data: Array(try #require(Data(base64urlEncoded: encoded))))
        let docType = document.issuerAuth.mso.docType
        let namespace = "org.iso.18013.5.1"
        let items: CBOR = [
            "docType": .utf8String(docType),
            "nameSpaces": [CBOR.utf8String(namespace): ["family_name": false]],
            "requestInfo": ["euWrprc": .byteString(Array(registration))]
        ]
        let docRequest: CBOR = ["itemsRequest": .tagged(.encodedCBORDataItem, .byteString(items.encode()))]
        let request = try DeviceRequest(cbor: ["version": "1.0", "docRequests": .array([docRequest])])
        let requested: RequestItems = [docType: [namespace: [RequestItem(elementIdentifier: "family_name")]]]

        let validated = try await validator.validateDeviceRequestCertificate(
            wrpac: nil, deviceRequest: request, itemsRequested: requested, documents: [document, document])

        #expect(validated)
        let warnings = await validator.wrpVpWarnings
        #expect(Set(warnings.keys) == ["", "cred0-0", "cred0-1"])
        #expect(warnings[""]?.contains { $0.reason == .statusMissing } == true)
        #expect(warnings["cred0-0"]?.map(\.reason) == [.overAskedClaims(docType: docType, claims: nil)])
        #expect(warnings["cred0-1"] == warnings["cred0-0"])
    }

    @Test("BLE registration scope accepts permitted claims and reports only extra claim paths", arguments: [false, true])
    func proximityRegistrationPermittedClaims(requestsExtraClaim: Bool) async throws {
        let signer = try fixture()
        let trust = configuration(.warning, anchors: [signer.certificate], wrprcPolicy: .warning)
        let validator = WrpVpRegistrationValidator(trustConfig: trust)
        let fixtureData = try #require(Data(name: "mdoc-mdl", ext: "txt", from: Bundle.module))
        let encoded = String(decoding: fixtureData, as: UTF8.self).filter { !$0.isWhitespace }
        let document = try IssuerSigned(data: Array(try #require(Data(base64urlEncoded: encoded))))
        let docType = document.issuerAuth.mso.docType
        let namespace = "org.iso.18013.5.1"
        let payload = try JSONSerialization.data(withJSONObject: [
            "sub": "registered-party",
            "srv_description": [],
            "credentials": [[
                "format": "mso_mdoc",
                "meta": ["doctype_value": docType],
                "claim": [["path": [namespace, "family_name"]]]
            ]]
        ])
        let registration = try signedToken(key: signer.key, certificate: signer.certificate, payload: payload, type: WRPRC_JWT_TYPE)
        let elements = requestsExtraClaim ? ["family_name", "given_name"] : ["family_name"]
        var namespaceItems: CBOR = [:]
        for element in elements {
            namespaceItems[.utf8String(element)] = false
        }
        let items: CBOR = [
            "docType": .utf8String(docType),
            "nameSpaces": [CBOR.utf8String(namespace): namespaceItems],
            "requestInfo": ["euWrprc": .byteString(Array(registration))]
        ]
        let docRequest: CBOR = ["itemsRequest": .tagged(.encodedCBORDataItem, .byteString(items.encode()))]
        let request = try DeviceRequest(cbor: ["version": "1.0", "docRequests": .array([docRequest])])
        let requested: RequestItems = [docType: [namespace: elements.map { RequestItem(elementIdentifier: $0) }]]

        let validated = try await validator.validateDeviceRequestCertificate(
            wrpac: nil, deviceRequest: request, itemsRequested: requested, documents: [document])

        #expect(validated)
        let permittedPath = ClaimPath([.claim(name: namespace), .claim(name: "family_name")])
        let decodedPolicy = try #require(await validator.wrpVpRegistrationPolicy)
        #expect(decodedPolicy.credentials?.first?.claims?.map(\.path) == [permittedPath])
        let warnings = await validator.wrpVpWarnings
        #expect(warnings[""]?.contains { $0.reason == .statusMissing } == true)
        #expect(warnings[""]?.contains { $0.reason == .other } == false)
        let scopeWarnings = warnings.filter { !$0.key.isEmpty }.mapValues { $0.map(\.reason) }
        if requestsExtraClaim {
            let extraPath = ClaimPath([.claim(name: namespace), .claim(name: "given_name")])
            #expect(scopeWarnings == ["cred0-0": [.overAskedClaims(docType: docType, claims: [extraPath])]])
        } else {
            #expect(scopeWarnings.isEmpty)
        }
    }
    #endif

    private struct StubNetworking: NetworkingServiceType {
        let data: Data
        var fails = false
        let session = URLSession(configuration: .ephemeral)
        func get(url: URL, headers: [String: String]) async -> Result<Data, NetworkingError> { fails ? .failure(.error("offline")) : .success(data) }
    }
}
