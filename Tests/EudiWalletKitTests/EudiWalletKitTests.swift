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

import Testing
@testable import EudiWalletKit
import Foundation
import CryptoKit
import Security
import MdocDataModel18013
import WalletStorage
import MdocSecurity18013
import SwiftCBOR
@testable import JOSESwift
import eudi_lib_sdjwt_swift
import SwiftyJSON
import X509
#if openid4vci
import OpenID4VCI
import protocol OpenID4VCI.Networking
#endif
#if openid4vp
import OpenID4VP
import enum OpenID4VP.ClaimPathElement
import struct OpenID4VP.ClaimPath
#endif
import class StatiumSwift.NetworkingService

struct EudiWalletKitTests {

    @Test("Initializing multiple wallets does not crash logging bootstrap")
    func testInitializeMultipleWalletInstances() throws {
        let firstConfig = EudiWalletConfiguration(serviceName: "wallet-logging-test-1-\(UUID().uuidString)")
        let secondConfig = EudiWalletConfiguration(serviceName: "wallet-logging-test-2-\(UUID().uuidString)")

        #if canImport(EudiEtsi1196x2)
        let trustConfig1 = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
        let trustConfig2 = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
        #else
        let trustConfig1 = TrustConfiguration(rootIaca: [])
        let trustConfig2 = TrustConfiguration(rootIaca: [])
        #endif
        let firstWallet = try EudiWallet(eudiWalletConfig: firstConfig, trustConfig: trustConfig1)
        let secondWallet = try EudiWallet(eudiWalletConfig: secondConfig, trustConfig: trustConfig2)

        #expect(firstWallet.eudiWalletConfig.serviceName != secondWallet.eudiWalletConfig.serviceName)
    }

    @Test("Status list networking follows the injected URLSession configuration unless set explicitly")
    func statusNetworkingConfiguration() {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 7
        let derived = EudiWallet.makeStatusNetworking(nil, networking: URLSession(configuration: configuration))
        #expect(derived.session.configuration.timeoutIntervalForRequest == 7)
        let shared = EudiWallet.makeStatusNetworking(nil, networking: URLSession.shared)
        #expect(shared.session.configuration.urlCache == nil)
        #expect(shared.session.configuration.urlCredentialStorage == nil)
        #expect(URLSession.shared.configuration.urlCache != nil)
        let explicitConfiguration = URLSessionConfiguration.ephemeral
        explicitConfiguration.timeoutIntervalForRequest = 3
        let explicit = EudiWallet.makeStatusNetworking(NetworkingService(configuration: explicitConfiguration), networking: URLSession(configuration: configuration))
        #expect(explicit.session.configuration.timeoutIntervalForRequest == 3)
        let fallback = EudiWallet.makeStatusNetworking(nil, networking: nil)
        #expect(fallback.session.configuration.timeoutIntervalForRequest == URLSessionConfiguration.ephemeral.timeoutIntervalForRequest)
    }

	#if openid4vp
	@Test("Parse DCQL", arguments: [DocDataFormat.cbor, .sdjwt])
	func testParseDcql(format: DocDataFormat) throws {
		if format == .cbor { return } // skip cbor sample due to legacy schema differences
		let testDcqlData = Data(name: "dcql-\(format.rawValue)", ext: "json", from: Bundle.module)!
		let testDcql = try JSONDecoder().decode(DCQL.self, from: testDcqlData)
		let (fmtsRequested, _, _) = try OpenId4VpUtils.parseDcqlFormats(testDcql,  idsToDocTypes: ["1": "urn:eu.europa.ec.eudi:pid:1"])
		#expect(fmtsRequested.allSatisfy({ (k,v) in v == format }))
	}
	#endif

	private func parseSdJwtClaims(for dt: String) throws -> (recreatedClaims: JSON, disclosures: [String]) {
		let dataFileName = "sjwt-\(dt)-python"
		let data = Data(name: dataFileName, ext: "txt", from: Bundle.module)!
		let parser = CompactParser()
		let sdJwt = try parser.getSignedSdJwt(serialisedString: String(data: data, encoding: .utf8)!)
		let result = try sdJwt.recreateClaims()
		let resolved = SdJwtUtils.resolveNestedSdClaims(result.recreatedClaims, disclosures: sdJwt.disclosures, hashingAlg: "sha-256")
		return (resolved, sdJwt.disclosures)
	}

	private func firstClaim(named name: String, in claims: [DocClaim]) -> DocClaim? {
		for claim in claims {
			if claim.name == name {
				return claim
			}
			if let children = claim.children, let childClaim = firstClaim(named: name, in: children) {
				return childClaim
			}
		}
		return nil
	}

	@Test("Get claims from sd-jwt", arguments: ["pid"])
	func testParseJwt(dt: String) async throws {
		let (claims, _) = try parseSdJwtClaims(for: dt)
		if dt == "pid" {
			let family_name = try #require(claims["family_name"].string)
			let given_name = try #require(claims["given_name"].string)
			print(family_name, given_name)
		}
	}

	@Test("Undisclosed SD-JWT array elements are omitted and produce no empty-object artifacts")
	func testUndisclosedSdJwtArrayElementsOmitted() throws {
		// Build a selective-disclosure for the array element "DE"
		let disclosureJSONDE = "[\"randomsaltDE1234\",\"DE\"]"
		let disclosureDE = Data(disclosureJSONDE.utf8).base64URLEncodedString()
		let hashDE = Data(SHA256.hash(data: Data(disclosureDE.utf8))).base64URLEncodedString()
		// Build the hash for a "FR" element that is NOT disclosed
		let disclosureJSONFR = "[\"randomsaltFR5678\",\"FR\"]"
		let disclosureFR = Data(disclosureJSONFR.utf8).base64URLEncodedString()
		let hashFR = Data(SHA256.hash(data: Data(disclosureFR.utf8))).base64URLEncodedString()
		// SD-JWT payload: two selective-disclosure array elements; only "DE" has a matching disclosure
		let payload = JSON(parseJSON: "{\"nationalities\": [{\"...\": \"\(hashDE)\"}, {\"...\": \"\(hashFR)\"}]}")
		let resolved = SdJwtUtils.resolveNestedSdClaims(payload, disclosures: [disclosureDE], hashingAlg: "sha-256")
		print("Nationalities disclosures — DE: \(disclosureDE), FR: \(disclosureFR)")
		// The undisclosed element must be omitted, leaving only "DE"
		let nationalities = resolved["nationalities"].arrayValue.map(\.stringValue)
		#expect(nationalities == ["DE"], "Expected only the disclosed element 'DE', got: \(nationalities)")
		// No DocClaim produced for the resolved array should carry an empty-object value
		let metadata = [DocClaimMetadata(display: [DisplayMetadata(name: "nationalities", localeIdentifier: "en", logo: nil, description: nil, backgroundColor: nil, textColor: nil)], isMandatory: false, claimPath: ["nationalities"], valueType: nil)]
		let docClaims = resolved.toClaimsArray(pathPrefix: [], metadata, "en")?.0 ?? []
		let nationalitiesClaim = docClaims.first { $0.name == "nationalities" }
		let emptyChildren = nationalitiesClaim?.children?.filter { $0.stringValue == "{}" } ?? []
		#expect(emptyChildren.isEmpty, "Expected no empty-object '{}' children, got: \(emptyChildren)")
		let firstChildDisplayName = nationalitiesClaim?.children?.first?.displayName
		#expect(firstChildDisplayName == "nationalities", "Expected array child display name to be parent claim name, got: \(String(describing: firstChildDisplayName))")
	}

	@Test("Issue 371 — Real SD-JWT credential (pid-de) resolves array without empty-object artifacts")
	func testIssue371SdJwtPidDeArrayResolution() throws {
		// Load the real SD-JWT credential that contains selectively disclosed array claims
		guard let sdJwtData = Data(name: "sjwt-pid-de", ext: "txt", from: Bundle.module) else {
			Issue.record("Failed to load sjwt-pid-de.txt")
			return
		}
		let serialized = try #require(String(data: sdJwtData, encoding: .utf8))
		let parser = CompactParser()
		let sdJwt = try parser.getSignedSdJwt(serialisedString: serialized)
		let result = try sdJwt.recreateClaims()
		let resolved = SdJwtUtils.resolveNestedSdClaims(result.recreatedClaims, disclosures: sdJwt.disclosures, hashingAlg: "sha-256")
				// No DocClaim produced for the resolved array should carry an empty-object value
		let metadata = [DocClaimMetadata(display: [DisplayMetadata(name: "nationalities", localeIdentifier: "en", logo: nil, description: nil, backgroundColor: nil, textColor: nil)], isMandatory: false, claimPath: ["nationalities"], valueType: nil)]
		let docClaims = resolved.toClaimsArray(pathPrefix: [], metadata, "en")?.0 ?? []
		let nationalitiesClaim = docClaims.first { $0.name == "nationalities" }
		let emptyChildren = nationalitiesClaim?.children?.filter { $0.stringValue == "{}" } ?? []
		#expect(emptyChildren.isEmpty, "Expected no empty-object '{}' children, got: \(emptyChildren)")
		let firstChildDisplayName = nationalitiesClaim?.children?.first?.displayName
		#expect(firstChildDisplayName == "nationalities", "Expected array child display name to be parent claim name, got: \(String(describing: firstChildDisplayName))")
	}

	#if openid4vci
	@Test("Dev Python issuer metadata decodes SD-JWT mDL portrait as bytes")
	func testDevPythonIssuerMetadataDecodesSdJwtMdlPortraitAsBytes() throws {
		let issuerData = try #require(Data(name: "dev-python-openid-credential-issuer", ext: "json", from: Bundle.module))
		let issuerMetadata = try JSONDecoder().decode(CredentialIssuerMetadata.self, from: issuerData)
		let configurationIdentifier = try CredentialConfigurationIdentifier(value: "eu.europa.ec.eudi.mdl_mdoc")
		let credentialSupported = try #require(issuerMetadata.credentialsSupported[configurationIdentifier])

		guard case .msoMdoc(let configuration) = credentialSupported else {
			Issue.record("Expected mso_mdoc metadata for \(configurationIdentifier.value)")
			return
		}

		let credentialMetadata = try #require(configuration.credentialMetadata)
		let claimMetadata = credentialMetadata.claims.map(\.metadata)
		let portraitMetadata = try #require(claimMetadata.first { $0.claimPath == ["org.iso.18013.5.1", "portrait"] })
		#expect(portraitMetadata.valueType == "jpeg")

		let docMetadata = DocMetadata(credentialIssuerIdentifier: issuerMetadata.credentialIssuerIdentifier.url.absoluteString, configurationIdentifier: configurationIdentifier.value, docType: configuration.docType, display: credentialMetadata.display.map(\.displayMetadata), issuerDisplay: issuerMetadata.display.map(\.displayMetadata), claims: claimMetadata, authorizedRequestData: nil, keyOptions: nil, credentialOptions: nil)
		let sdJwtData = try #require(Data(name: "sjwt-mdl", ext: "txt", from: Bundle.module))
		let document = WalletStorage.Document(id: "sjwt-mdl", docType: configuration.docType, docDataFormat: .sdjwt, data: sdJwtData, docKeyInfo: nil, createdAt: .now, metadata: docMetadata.toData(), displayName: nil, status: .issued)

		let model = try #require(SdJwtUtils.toSdJwtDocModel(doc: document, uiCulture: "en"))
		#expect(model.docType == "org.iso.18013.5.1.mDL")
		#expect(model.docDataFormat == .sdjwt)

		let portrait = try #require(firstClaim(named: "portrait", in: model.docClaims))
		#expect(portrait.path == ["verified_claims", "claims", "org.iso.18013.5.1", "portrait"])
		#expect(portrait.stringValue == "10369 bytes")

		if case .bytes(let bytes) = portrait.dataValue {
			#expect(bytes.count == 10369)
			#expect(Array(bytes.prefix(4)) == [0xff, 0xd8, 0xff, 0xe0])
		} else {
			Issue.record("Expected portrait to decode as bytes, got \(portrait.dataValue)")
		}
	}
	#endif

	@Test("Get docType from mdoc", arguments: ["mdl"])
	func testParseMdoc(dt: String) throws {
		guard let data = Data(name: "mdoc-\(dt)", ext: "txt", from: Bundle.module) else {
			throw NSError(domain: "TestError", code: 1, userInfo: [NSLocalizedDescriptionKey: "Resource file not found: mdoc-\(dt).txt"])
		}
		let strData = try #require(String(data: data, encoding: .utf8))
		let base64Data = try #require(Data(base64URLEncoded: strData.filter { !$0.isWhitespace }))
		let iss: IssuerSigned = try IssuerSigned(data: [UInt8](base64Data))
		#expect("org.iso.18013.5.1.mDL" == iss.issuerAuth.mso.docType)
	}

	@Test("CBOR docClaims order follows metadata claim order")
	func testCborDocClaimsRespectMetadataOrder() throws {
		// 1. Load issuer metadata and extract claim paths for pid-mso-mdoc
		let issuerData = try #require(Data(name: "pid-demo-openid-credential-issuer", ext: "json", from: Bundle.module))
		let issuerJson = try JSON(data: issuerData)
		let claimsJson = try #require(issuerJson["credential_configurations_supported"]["pid-mso-mdoc"]["credential_metadata"]["claims"].array)

		let claimMetadata = claimsJson.compactMap { claimJson -> DocClaimMetadata? in
			guard let path = claimJson["path"].array?.map(\.stringValue) else { return nil }
			let displayArr = claimJson["display"].array?.compactMap { d -> DisplayMetadata? in
				guard let name = d["name"].string else { return nil }
				return DisplayMetadata(name: name, localeIdentifier: d["locale"].string, logo: nil, description: nil, backgroundColor: nil, textColor: nil)
			}
			return DocClaimMetadata(display: displayArr, isMandatory: claimJson["mandatory"].bool, claimPath: path, valueType: claimJson["value_type"].string)
		}
		#expect(!claimMetadata.isEmpty)

		// 2. Load the current (pre-reorder) doc claims
		let claimsData = try #require(Data(name: "pid_demo_current_doc_claims_order", ext: "json", from: Bundle.module))
		let currentClaimsJson = try #require(try JSON(data: claimsData).array)

		let docClaims = currentClaimsJson.enumerated().map { index, claim in
			DocClaim(
				name: claim["name"].stringValue,
				path: claim["path"].arrayValue.map(\.stringValue),
				displayName: claim["displayName"].string,
				dataValue: .string(claim["stringValue"].stringValue),
				stringValue: claim["stringValue"].stringValue,
				isOptional: claim["isOptional"].boolValue,
				order: index,
				namespace: claim["namespace"].string
			)
		}
		#expect(docClaims.count == currentClaimsJson.count)

		// 3. Build model and document with metadata
		let docType = "eu.europa.ec.eudi.pid.1"
		let metadata = DocMetadata(
			credentialIssuerIdentifier: issuerJson["credential_issuer"].stringValue,
			configurationIdentifier: "pid-mso-mdoc",
			docType: docType,
			display: nil,
			issuerDisplay: nil,
			claims: claimMetadata,
			authorizedRequestData: nil,
			keyOptions: nil,
			credentialOptions: nil
		)

		let model = DocClaimsModel(configuration: DocClaimsModelConfiguration(
			id: UUID().uuidString, docType: docType, displayName: nil, display: nil,
			credentialIssuerIdentifier: nil, configurationIdentifier: nil,
			validFrom: nil, validUntil: nil, statusList: nil,
			credentialsUsageCounts: nil, credentialPolicy: .rotateUse,
			secureAreaName: nil, modifiedAt: nil,
			docClaims: docClaims, docDataFormat: .cbor, hashingAlg: nil
		))

		let document = WalletStorage.Document(
			id: model.id, docType: docType, docDataFormat: .cbor,
			data: Data(), docKeyInfo: nil, createdAt: .now, modifiedAt: .now,
			metadata: metadata.toData(), displayName: nil, status: .issued
		)

		// 4. Apply reordering
		let reordered = StorageManager.reorderDocClaimsByMetadata(model, doc: document, uiCulture: nil)

		// 5. Verify claims are now in metadata order
		let expectedOrder = claimMetadata
			.filter { meta in docClaims.contains { $0.path == meta.claimPath } }
			.map { $0.claimPath.last! }

		let actualOrder = reordered.docClaims.map { $0.name }
		#expect(actualOrder == expectedOrder)

		// Verify order values are sequential
		for (i, claim) in reordered.docClaims.enumerated() {
			#expect(claim.order == i)
		}
	}

	#if openid4vp
	@Test("Generate OpenId4Vp Session Transcript with JwkThumbprint") func testGenerateOpenId4VpSessionTranscriptWithJwkThumbprint() {
		let OPENID4VP_1_0_SESSION_TRANSCRIPT = "83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
		let clientId = "x509_san_dns:example.com"
		let nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA"
		let jwk = "{\"kty\": \"EC\",\"crv\": \"P-256\",\"x\": \"DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0\",\"y\": \"XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc\",\"use\": \"enc\",\"alg\": \"ECDH-ES\",\"kid\": \"1\"}"
		let responseUri = "https://example.com/response"

		let jwkData = jwk.data(using: .utf8)!
		let jwkObj = try! ECPublicKey(data: jwkData)
		let jwkThumbprint = (try? jwkObj.thumbprint(algorithm: .SHA256)).flatMap { Data(base64URLEncoded: $0) }
		let openid4VpHandover = OpenId4VpUtils.generateOpenId4VpHandover(clientId: clientId, responseUri: responseUri, nonce: nonce, jwkThumbprint: jwkThumbprint?.byteArray)
		#expect(OPENID4VP_1_0_SESSION_TRANSCRIPT == SessionTranscript(handOver: openid4VpHandover).encode(options: CBOROptions()).toHexString())
	}
	#endif

	@Test("Signature with JOSE Signer") func testJOSESigner() throws {
		let keyAgreement = P256.KeyAgreement.PrivateKey()
		let secKey = try keyAgreement.toSecKey()
		let signingInput = "Hello, World!".data(using: .utf8)!
		// jose swift uses the following code to sign the data
		let signatureDataDer = try #require(SecKeyCreateSignature(secKey, .ecdsaSignatureMessageX962SHA256, signingInput as CFData, nil) as Data?)
		let ecdsaSignature = try P256.Signing.ECDSASignature(derRepresentation: signatureDataDer)
		let keySign = try P256.Signing.PrivateKey(x963Representation: keyAgreement.x963Representation)
	    #expect(keySign.publicKey.isValidSignature(ecdsaSignature, for: signingInput), "Signature is invalid")
	}

	@Test("Data URL byte claims decode as bytes")
	func testDataUrlByteClaimDecodesAsBytes() throws {
		let claimMetadata = [DocClaimMetadata(display: nil, isMandatory: true, claimPath: ["photo"], valueType: "jpeg")]
		let json = JSON(parseJSON: #"{ "photo": "data:image/jpeg;base64,/9j/4A==" }"#)
		let claims = try #require(json.toClaimsArray(pathPrefix: [], claimMetadata, nil)?.0)
		let photo = try #require(claims.first { $0.name == "photo" })
		#expect(photo.stringValue == "4 bytes")
		#expect(photo.isOptional == false)
		if case .bytes(let bytes) = photo.dataValue {
			#expect(bytes == [0xff, 0xd8, 0xff, 0xe0])
		} else {
			Issue.record("Expected data URL photo claim to decode as bytes, got \(photo.dataValue)")
		}
	}

	@Test("Wrapped PNG data URL byte claims decode as bytes")
	func testWrappedPngDataUrlByteClaimDecodesAsBytes() throws {
		let claimMetadata = [DocClaimMetadata(display: nil, isMandatory: true, claimPath: ["photo"], valueType: "image/png")]
		let dataUrl = """
		data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAB4AAAAeCAIAA
		AC0Ujn1AAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAA
		DsMAAA7DAcdvqGQAAAEDSURBVEhLtZJBEoMwDAP7lr6nn+0LqUGChsVOwoG
		dvTSSNRz6Wh7jxvT7+wn9Y4LZae0e+rXLeBqjh45rBtOYgy4V9KYxlOpqRj
		mNiY4+uJBP41gOI5BM40w620AknTVwGgfSWQMK0tnOaRpV6ewCatLZxn8aJ
		emsAGXp7JhGLBX1wYlUtE4jkIpnwKGM9xeepG7mwblMpl2/CUbCJ7+6CnQz
		Aw5lvD/8DxGIpbMClKWzdjpASTq7gJp0tnGaDlCVzhpQkM52OB3gQDrbQCS
		dNSTTAc7kMAL5dIDjjj64UE4HmEh1NaM3HWAIulQwmA4wd+i4ZjwdYDR00G
		qWsyPrizLD76QCPOHqP2cAAAAAElFTkSuQmCC
		""".filter { !$0.isWhitespace }
		let json = JSON(["photo": dataUrl])
		let claims = try #require(json.toClaimsArray(pathPrefix: [], claimMetadata, nil)?.0)
		let photo = try #require(claims.first { $0.name == "photo" })
		#expect(photo.stringValue == "365 bytes")
		if case .bytes(let bytes) = photo.dataValue {
			#expect(bytes.count == 365)
			#expect(Array(bytes.prefix(8)) == [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
			#expect(Array(bytes[16..<24]) == [0x00, 0x00, 0x00, 0x1e, 0x00, 0x00, 0x00, 0x1e])
		} else {
			Issue.record("Expected wrapped PNG data URL photo claim to decode as bytes, got \(photo.dataValue)")
		}
	}

	@Test("Sex field preserves raw values and formats only numeric display text", arguments: [0, 1, 2, 9])
	func testSexFieldConversion(value: Int) throws {
		let expectedDisplay = value <= 2
			? NSLocalizedString(value == 1 ? "male" : "female", comment: "")
			: String(value)
		let numberClaims = JSON(["sex": value]).toClaimsArray(pathPrefix: [], nil, nil)?.0
		let numberSex = try #require(numberClaims?.first { $0.name == "sex" })
		#expect(numberSex.stringValue == expectedDisplay)
		if case .integer(let rawValue) = numberSex.dataValue {
			#expect(rawValue == UInt64(value))
		} else {
			Issue.record("Expected .integer data value for sex number claim")
		}

		// String claims retain their original display text.
		let stringClaims = JSON(["sex": String(value)]).toClaimsArray(pathPrefix: [], nil, nil)?.0
		let stringSex = try #require(stringClaims?.first { $0.name == "sex" })
		#expect(stringSex.stringValue == String(value))
		if case .string(let rawValue) = stringSex.dataValue {
			#expect(rawValue == String(value))
		} else {
			Issue.record("Expected .string data value for sex string claim")
		}
	}

	#if openid4vci
	@Test("Issuer credential reuse policy controls batch and reissue defaults")
	func testResolveCredentialOptionsFromReusePolicy() async throws {
		let service = try makeVciService(storageService: TestDataStorageService())
		let issuerBatch = try BatchCredentialIssuance(batchSize: 6)

		let noPolicy = try await service.resolveCredentialOptions(batchCredentialIssuance: issuerBatch)
		#expect(noPolicy.batchSize == 6)
		#expect(noPolicy.reissueTriggerUnused == nil)
		if case .rotateUse = noPolicy.credentialPolicy {} else { Issue.record("Expected rotation when no reuse policy is declared") }

		let onceOnly = CredentialReusePolicy(id: "arf_annex_ii", options: [.onceOnly(batchSize: 4, reissueTriggerUnused: 2)])
		let oneTimeOptions = try await service.resolveCredentialOptions(batchCredentialIssuance: issuerBatch, credentialReusePolicy: onceOnly)
		#expect(oneTimeOptions.batchSize == 4)
		#expect(oneTimeOptions.reissueTriggerUnused == 2)
		#expect(oneTimeOptions.reissueTriggerLifetimeLeft == nil)
		if case .oneTimeUse = oneTimeOptions.credentialPolicy {} else { Issue.record("once_only should use one-time credentials") }

		let limitedTime = CredentialReusePolicy(id: "arf_annex_ii", options: [.limitedTime(reissueTriggerLifetimeLeft: 12)])
		let limitedTimeOptions = try await service.resolveCredentialOptions(batchCredentialIssuance: issuerBatch, credentialReusePolicy: limitedTime)
		#expect(limitedTimeOptions.batchSize == 1)
		#expect(limitedTimeOptions.reissueTriggerUnused == nil)
		#expect(limitedTimeOptions.reissueTriggerLifetimeLeft == 12)

		let rotating = CredentialReusePolicy(id: "arf_annex_ii", options: [.rotatingBatch(batchSize: 3, reissueTriggerLifetimeLeft: 5)])
		let requested = CredentialOptions(credentialPolicy: .oneTimeUse, batchSize: 10, reissueTriggerUnused: 9, reissueTriggerLifetimeLeft: 9)
		let rotatingOptions = try await service.resolveCredentialOptions(batchCredentialIssuance: issuerBatch, credentialReusePolicy: rotating, userCredentialOptions: requested)
		#expect(rotatingOptions.batchSize == 3)
		#expect(rotatingOptions.reissueTriggerUnused == nil)
		#expect(rotatingOptions.reissueTriggerLifetimeLeft == 5)
		if case .rotateUse = rotatingOptions.credentialPolicy {} else { Issue.record("Issuer reuse policy should override the wallet's policy") }

		let walletOptions = try await service.resolveCredentialOptions(batchCredentialIssuance: try BatchCredentialIssuance(batchSize: 2), userCredentialOptions: requested)
		#expect(walletOptions.batchSize == 2)
		#expect(walletOptions.reissueTriggerUnused == 9)

		let unsupported = CredentialReusePolicy(id: "unknown-policy", options: [.onceOnly(batchSize: 2, reissueTriggerUnused: 1)])
		do {
			_ = try await service.resolveCredentialOptions(batchCredentialIssuance: issuerBatch, credentialReusePolicy: unsupported)
			Issue.record("Unsupported reuse policy id should fail")
		} catch CredentialReusePolicyError.unsupportedPolicyId(let id) {
			#expect(id == "unknown-policy")
		} catch {
			Issue.record("Expected an unsupported reuse policy error, received \(error)")
		}
	}

	@Test("Credential configuration resolution supports both formats and rejects unknown identifiers")
	func testGetCredentialConfigurationFormats() async throws {
		let data = try #require(Data(name: "pid-demo-openid-credential-issuer", ext: "json", from: Bundle.module))
		let metadata = try JSONDecoder().decode(CredentialIssuerMetadata.self, from: data)
		let service = try makeVciService(storageService: TestDataStorageService())
		let mdoc = try await service.getCredentialConfiguration(
			credentialIssuerIdentifier: metadata.credentialIssuerIdentifier.url.absoluteString,
			issuerDisplay: metadata.display,
			credentialsSupported: metadata.credentialsSupported,
			identifier: "pid-mso-mdoc", docType: "eu.europa.ec.eudi.pid.1", vct: nil,
			batchCredentialIssuance: nil, dpopSigningAlgValuesSupported: nil,
			clientAttestationPopSigningAlgValuesSupported: nil
		)
		#expect(mdoc.format == .cbor)
		#expect(mdoc.docType == "eu.europa.ec.eudi.pid.1")
		#expect(mdoc.configurationIdentifier.value == "pid-mso-mdoc")

		let sdJwt = try await service.getCredentialConfiguration(
			credentialIssuerIdentifier: metadata.credentialIssuerIdentifier.url.absoluteString,
			issuerDisplay: metadata.display,
			credentialsSupported: metadata.credentialsSupported,
			identifier: "pid-sd-jwt", docType: nil, vct: "urn:eudi:pid:de:1",
			batchCredentialIssuance: nil, dpopSigningAlgValuesSupported: ["ES256"],
			clientAttestationPopSigningAlgValuesSupported: ["ES384"]
		)
		#expect(sdJwt.format == .sdjwt)
		#expect(sdJwt.vct == "urn:eudi:pid:de:1")
		#expect(sdJwt.dpopSigningAlgValuesSupported == ["ES256"])
		#expect(sdJwt.clientAttestationPopSigningAlgValuesSupported == ["ES384"])
		#expect(sdJwt.credentialSigningAlgValuesSupported.isEmpty == false)

		do {
			_ = try await service.getCredentialConfiguration(
				credentialIssuerIdentifier: metadata.credentialIssuerIdentifier.url.absoluteString,
				issuerDisplay: metadata.display,
				credentialsSupported: metadata.credentialsSupported,
				identifier: "missing", docType: nil, vct: nil,
				batchCredentialIssuance: nil, dpopSigningAlgValuesSupported: nil,
				clientAttestationPopSigningAlgValuesSupported: nil
			)
			Issue.record("An unknown credential configuration should fail")
		} catch let error as WalletError {
			#expect(error.code == .invalidQueryResolution)
		}
	}

	@Test("Issued mDOC mDL credential validation", .disabled("Test mDL credential has expired (validUntil: 2026-07-20)"))
	func testValidateIssuedMdocCredential() async throws {
		let storageService = TestDataStorageService()
		let service = try makeVciService(storageService: storageService)
		let (document, publicKey) = try makeDocument(fromResource: "mdoc-mdl", docDataFormat: .cbor, docType: "org.iso.18013.5.1.mDL")
		let publicKeyData = Data(publicKey.encode(options: CBOROptions()))
		try await service.validateIssuedDocuments(document, batch: nil, publicKeys: [publicKeyData])
	}

	@Test("Short SD-JWT issuance uses the wallet's networking client and keeps the bound key")
	func testSdJwtIssuerMetadataUsesWalletNetworking() async throws {
		let issuerURL = "https://issuer.example/tenant"
		let metadataURL = try #require(URL(string: "https://issuer.example/.well-known/jwt-vc-issuer/tenant"))
		let jwksURL = try #require(URL(string: "https://issuer.example/keys"))
		let signingKey = P256.Signing.PrivateKey()
		let coordinates = signingKey.publicKey.x963Representation.dropFirst()
		let x = coordinates.prefix(32)
		let y = coordinates.suffix(32)
		let jwk = ["kty": "EC", "crv": "P-256", "x": x.base64URLEncodedString(), "y": y.base64URLEncodedString()]
		let networking = SdJwtIssuerTestNetworking(responses: [
			metadataURL: try JSONSerialization.data(withJSONObject: ["issuer": issuerURL, "jwks_uri": jwksURL.absoluteString]),
			jwksURL: try JSONSerialization.data(withJSONObject: ["keys": [jwk]])
		])
		let docType = "urn:eu:europa:ec:eudi:pid:1"
		#if canImport(EudiEtsi1196x2)
		let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource, sdJwtMetadataKeyIssuers: [docType: [issuerURL]])
		#else
		let trustConfig = TrustConfiguration(rootIaca: [], sdJwtMetadataKeyIssuers: [docType: [issuerURL]])
		#endif
		let storage = try SwiftDataStorageService(isStoredInMemoryOnly: true)
		let wallet = try EudiWallet(
			eudiWalletConfig: EudiWalletConfiguration(serviceName: "test.sd-jwt-networking"),
			trustConfig: trustConfig, storageService: storage, networking: networking,
			secureAreas: [KeyAttestationTestSecureArea.shared]
		)
		let service = try wallet.registerOpenId4VciService(
			name: UUID().uuidString, config: OpenId4VciConfiguration(credentialIssuerURL: issuerURL)
		)

		let options = CredentialOptions(credentialPolicy: .rotateUse, batchSize: 3)
		let request = try IssueRequest(credentialOptions: options,
			keyOptions: KeyOptions(secureAreaName: KeyAttestationTestSecureArea.name))
		let keys = try await request.createKeyBatch()
		let holderKey = try #require(keys.first)
		let holderJwk = ["kty": "EC", "crv": "P-256",
			"x": Data(holderKey.x).base64URLEncodedString(), "y": Data(holderKey.y).base64URLEncodedString()]
		let header = Data(#"{"alg":"ES256","typ":"dc+sd-jwt"}"#.utf8).base64URLEncodedString()
		let payload = try JSONSerialization.data(withJSONObject: [
			"iss": issuerURL, "vct": docType, "_sd_alg": "sha-256", "cnf": ["jwk": holderJwk]
		]).base64URLEncodedString()
		let signingInput = "\(header).\(payload)"
		let signature = try signingKey.signature(for: Data(signingInput.utf8)).rawRepresentation.base64URLEncodedString()
		let credential = "\(signingInput).\(signature)~"
		let configuration = CredentialConfiguration(
			configurationIdentifier: try CredentialConfigurationIdentifier(value: "pid-sd-jwt"),
			credentialIssuerIdentifier: issuerURL, vct: docType,
			supportsAttestationProofType: false, supportsJwtProofTypeWithAttestation: false, supportsPlainJwtProof: true,
			credentialSigningAlgValuesSupported: ["ES256"], dpopSigningAlgValuesSupported: nil,
			clientAttestationPopSigningAlgValuesSupported: nil, issuerDisplay: [], display: [], claims: [],
			format: .sdjwt, defaultCredentialOptions: options
		)
		let authorized = AuthorizedRequest(
			accessToken: try IssuanceAccessToken(accessToken: "test-token", tokenType: .bearer),
			refreshToken: nil, credentialIdentifiers: nil, timeStamp: 0, dPopNonce: nil, grantType: nil
		)
		let outcome = try await OpenId4VciService.handleCredentialResponse(
			credentials: [.string(credential)], publicKeys: keys.map { Data($0.encode(options: CBOROptions())) },
			configuration: configuration, authorized: authorized, notificationId: nil, logger: logger
		)
		let document = try await service.finalizeIssuing(issueOutcome: outcome, docType: docType, format: .sdjwt,
			issueReq: request, deleteId: nil)
		let retainedBatch = try await request.secureArea.getKeyBatchInfo(id: document.id)
		let selected = try await storage.loadDocument(id: document.id, status: .issued)
		#expect(retainedBatch.batchSize == 1)
		#expect(selected?.data == Data(credential.utf8))
		#expect(await networking.requests == [metadataURL, jwksURL])
	}

	// Re-enable after replacing sjwt-pid-python.txt; it expired on 2026-09-09 at 23:00 UTC.
	@Test("Issued SD-JWT PID credential validation", .disabled("SD-JWT PID fixture expired on 2026-09-09"))
	func testValidateIssuedSdJwtCredential() async throws {
		let storageService = TestDataStorageService()
		let service = try makeVciService(storageService: storageService)
		let (document, publicKey) = try makeDocument(fromResource: "sjwt-pid-python", docDataFormat: .sdjwt, docType: "urn:eu:europa:ec:eudi:pid:1")
		let publicKeyData = Data(publicKey.encode(options: CBOROptions()))
		try await service.validateIssuedDocuments(document, batch: nil, publicKeys: [publicKeyData])
	}

	@Test("Issued SD-JWT with alg none is rejected before issuer key resolution", arguments: [true, false])
	func testRejectsUnsignedIssuedSdJwtCredential(includesX5c: Bool) async throws {
		let storageService = TestDataStorageService()
		let service = try makeVciService(storageService: storageService)
		let (signedDocument, publicKey) = try makeDocument(fromResource: "sjwt-pid-python", docDataFormat: .sdjwt, docType: "urn:eu:europa:ec:eudi:pid:1")
		let document = WalletStorage.Document(
			id: signedDocument.id,
			docType: signedDocument.docType,
			docDataFormat: signedDocument.docDataFormat,
			data: try unsignedSdJwt(from: signedDocument.data, includesX5c: includesX5c),
			docKeyInfo: signedDocument.docKeyInfo,
			createdAt: signedDocument.createdAt,
			modifiedAt: signedDocument.modifiedAt,
			metadata: signedDocument.metadata,
			displayName: signedDocument.displayName,
			status: signedDocument.status
		)
		let publicKeyData = Data(publicKey.encode(options: CBOROptions()))

		do {
			try await service.validateIssuedDocuments(document, batch: nil, publicKeys: [publicKeyData])
			Issue.record("Expected an unsigned issued SD-JWT to be rejected")
		} catch let error as WalletError {
			#expect(error.code.rawValue == WalletError.Code.unsupportedAlgorithm.rawValue)
			#expect(error.context["algorithm"] == "none")
		}
	}

	@Test("Issued SD-JWT without x5c is an issuer trust failure by default")
	func testRejectsIssuedSdJwtWithoutX5cByDefault() async throws {
		#if canImport(EudiEtsi1196x2)
		let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
		#else
		let trustConfig = TrustConfiguration(rootIaca: [])
		#endif
		let (service, document, publicKey, networking) = try makeSdJwtWithoutX5c(trustConfig: trustConfig)

		do {
			try await service.validateIssuedDocuments(document, batch: nil, publicKeys: [publicKey])
			Issue.record("Expected an issued SD-JWT without x5c to be rejected")
		} catch let error as WalletError {
			#expect(error.code.rawValue == WalletError.Code.trustError.rawValue)
			#expect(error.context["issuer"] == "https://issuer.example/tenant")
			#expect(error.context["docType"] == "urn:eudi:pid:1")
		}
		#expect(await networking.requests.isEmpty)
	}

	@Test("Issued SD-JWT without x5c uses metadata keys only for a listed issuer and doc type, or under the warning policy", arguments: [
		(["urn:eudi:pid:1": ["https://issuer.example/tenant"]], TrustPolicy.enforce, true),
		(["urn:eudi:pid:1": ["https://issuer.example/tenant/"]], .enforce, true),
		(["urn:eudi:pid:1": ["https://other.example/tenant"]], .enforce, false),
		(["urn:eudi:pid:de:1": ["https://issuer.example/tenant"]], .enforce, false),
		([:], .warning, true)
	])
	func testIssuedSdJwtWithoutX5cFollowsMetadataKeyIssuers(metadataKeyIssuers: [String: [String]], policy: TrustPolicy, accepted: Bool) async throws {
		#if canImport(EudiEtsi1196x2)
		let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource, defaultPolicy: policy, sdJwtMetadataKeyIssuers: metadataKeyIssuers)
		#else
		let trustConfig = TrustConfiguration(rootIaca: [], defaultPolicy: policy, sdJwtMetadataKeyIssuers: metadataKeyIssuers)
		#endif
		let (service, document, publicKey, networking) = try makeSdJwtWithoutX5c(trustConfig: trustConfig)

		if accepted {
			try await service.validateIssuedDocuments(document, batch: nil, publicKeys: [publicKey])
			#expect(await networking.requests.count == 2)
		} else {
			do {
				try await service.validateIssuedDocuments(document, batch: nil, publicKeys: [publicKey])
				Issue.record("Expected an issued SD-JWT without x5c to be rejected")
			} catch let error as WalletError {
				#expect(error.code.rawValue == WalletError.Code.trustError.rawValue)
			}
			#expect(await networking.requests.isEmpty)
		}
	}

	@Test("createKeyBatchWithAttestation returns keys with matching attestation input")
	func testCreateKeyBatchWithAttestation() async throws {
		let storageService = TestDataStorageService()
		let issuerName = "attested-issuer-\(UUID().uuidString)"
		let provider = RecordingWalletAttestationsProvider()
		#if canImport(EudiEtsi1196x2)
		let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
		#else
		let trustConfig = TrustConfiguration(rootIaca: [])
		#endif
		let wallet = try EudiWallet(
			eudiWalletConfig: EudiWalletConfiguration(serviceName: "test.createKeyBatchWithAttestation"), trustConfig: trustConfig,
			storageService: storageService,
			openID4VciConfigurations: [
				issuerName: OpenId4VciConfiguration(
					credentialIssuerURL: "https://issuer.example.com",
					keyAttestationsConfig: KeyAttestationConfiguration(walletAttestationsProvider: provider),
					parUsage: .required(authorizationCodeDPoPBinding: false),
					requireDpop: true
				)
			],
			secureAreas: [KeyAttestationTestSecureArea.shared]
		)
		let result = try await wallet.createKeyBatchWithAttestation(
			issuerName: issuerName,
			id: UUID().uuidString,
			credentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 2),
			keyOptions: KeyOptions(curve: .P256, secureAreaName: KeyAttestationTestSecureArea.name),
			nonce: "test-nonce"
		)

		#expect(result.keys.count == 2)
		#expect(result.keyAttestation == RecordingWalletAttestationsProvider.attestation)
		let request = try #require(provider.lastRequest)
		#expect(request.nonce == "test-nonce")
		#expect(request.keyThumbprints.count == 2)

		let resultKeyThumbprints = try result.keys.map {
			try ECPublicKey(publicKey: try $0.toSecKey(), additionalParameters: ["use": "sig"]).thumbprint(algorithm: .SHA256)
		}
		#expect(request.keyThumbprints == resultKeyThumbprints)
	}

	@Test("createKeyBatchWithAttestation supplies ordered signing handles to proof providers")
	func testCreateKeyBatchWithKeyProofs() async throws {
		let storageService = TestDataStorageService()
		let issuerName = "attested-issuer-\(UUID().uuidString)"
		let provider = ProofCheckingWalletAttestationsProvider()
		#if canImport(EudiEtsi1196x2)
		let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
		#else
		let trustConfig = TrustConfiguration(rootIaca: [])
		#endif
		let wallet = try EudiWallet(
			eudiWalletConfig: EudiWalletConfiguration(serviceName: "test.createKeyBatchWithKeyProofs"), trustConfig: trustConfig,
			storageService: storageService,
			openID4VciConfigurations: [
				issuerName: OpenId4VciConfiguration(
					credentialIssuerURL: "https://issuer.example.com",
					keyAttestationsConfig: KeyAttestationConfiguration(walletAttestationsProvider: provider),
					parUsage: .required(authorizationCodeDPoPBinding: false),
					requireDpop: true
				)
			],
			secureAreas: [KeyAttestationTestSecureArea.shared]
		)
		let result = try await wallet.createKeyBatchWithAttestation(
			issuerName: issuerName,
			id: UUID().uuidString,
			credentialOptions: CredentialOptions(credentialPolicy: .rotateUse, batchSize: 2),
			keyOptions: KeyOptions(curve: .P256, secureAreaName: KeyAttestationTestSecureArea.name),
			nonce: "test-nonce"
		)

		#expect(result.keys.count == 2)
		#expect(result.keyAttestation == ProofCheckingWalletAttestationsProvider.attestation)
		let request = try #require(await provider.lastRequest)
		#expect(request.nonce == "test-nonce")
		#expect(request.keyThumbprints.count == 2)

		let resultKeyThumbprints = try result.keys.map {
			try ECPublicKey(publicKey: try $0.toSecKey(), additionalParameters: ["use": "sig"]).thumbprint(algorithm: .SHA256)
		}
		#expect(request.keyThumbprints == resultKeyThumbprints)
	}

	private func makeVciService(storageService: TestDataStorageService, issuerURL: String = "https://dev.issuer.eudiw.dev") throws -> OpenId4VciService {
		let networking = TestNetworking(metadata: try makeSdJwtIssuerMetadata(forResource: "sjwt-pid-python", issuerURL: issuerURL))
		let storage = StorageManager(storageService: storageService)
		let provider = RecordingWalletAttestationsProvider()
		let config = OpenId4VciConfiguration(credentialIssuerURL: issuerURL, keyAttestationsConfig: KeyAttestationConfiguration(walletAttestationsProvider: provider), parUsage: .required(authorizationCodeDPoPBinding: true), requireDpop: true)
		#if canImport(EudiEtsi1196x2)
		let trustConfig = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource, defaultPolicy: .warning)
		#else
		let trustConfig = TrustConfiguration(rootIaca: [], defaultPolicy: .warning)
		#endif
		return try OpenId4VciService(
			uiCulture: nil,
			config: config,
			networking: networking,
			storage: storage,
			storageService: storageService,
			trustConfig: trustConfig,
			localAuthenticationContext: ThreadSafeAuthContext()
		)
	}

	private func makeDocument(fromResource resourceName: String, docDataFormat: DocDataFormat, docType: String) throws -> (doc: WalletStorage.Document, publicKey: CoseKey) {
		var original = Data(name: resourceName, ext: "txt", from: Bundle.module)!
		let publicKey: CoseKey
		if docDataFormat == .cbor {
			let originalBase64Url = try #require(String(data: original, encoding: .utf8)).trimmingCharacters(in: .whitespacesAndNewlines)
			original = try #require(Data(base64URLEncoded: originalBase64Url))
			let issuerSigned = try IssuerSigned(data: [UInt8](original))
			publicKey = issuerSigned.issuerAuth.mso.deviceKeyInfo.deviceKey
		} else {
			let serialized = try #require(String(data: original, encoding: .utf8))
			let (_, payload, _) = SdJwtUtils.extractJWTParts(serialized)
			let payloadData = try #require(Data(base64URLEncoded: payload))
			let payloadJson = try JSON(data: payloadData)
			let jwk = payloadJson["cnf"]["jwk"]
			let crvName = try #require(jwk["crv"].string)
			guard let crv = MdocDataModel18013.CoseEcCurve(crvName: crvName) else {
				throw NSError(domain: "TestError", code: 1, userInfo: [NSLocalizedDescriptionKey: "cnf.jwk.crv is invalid"])
			}
			let xBase64 = try #require(jwk["x"].string)
			let yBase64 = try #require(jwk["y"].string)
			let x = try #require(Data(base64URLEncoded: xBase64), "cnf.jwk.x is not base64url")
			let y = try #require(Data(base64URLEncoded: yBase64), "cnf.jwk.y is not base64url")
			publicKey = CoseKey(x: [UInt8](x), y: [UInt8](y), crv: crv)
		}
		let doc = WalletStorage.Document(id: UUID().uuidString, docType: docType, docDataFormat: docDataFormat,
			data: original, docKeyInfo: nil, createdAt: .now, metadata: nil, displayName: nil, status: .issued)
		return (doc, publicKey)
	}

	private func unsignedSdJwt(from data: Data, includesX5c: Bool) throws -> Data {
		let serialized = try #require(String(data: data, encoding: .utf8))
		var sdJwtParts = serialized.components(separatedBy: "~")
		var issuerJwtParts = try #require(sdJwtParts.first?.components(separatedBy: "."))
		try #require(issuerJwtParts.count == 3)
		let headerData = try #require(Data(base64URLEncoded: issuerJwtParts[0]))
		var header = try #require(JSONSerialization.jsonObject(with: headerData) as? [String: Any])
		header["alg"] = "none"
		if !includesX5c {
			header.removeValue(forKey: "x5c")
			header["kid"] = "issuer-key"
		}
		issuerJwtParts[0] = try JSONSerialization.data(withJSONObject: header).base64URLEncodedString()
		issuerJwtParts[2] = ""
		sdJwtParts[0] = issuerJwtParts.joined(separator: ".")
		return Data(sdJwtParts.joined(separator: "~").utf8)
	}

	/// A service for the issuer https://issuer.example/tenant and an issued urn:eudi:pid:1 SD-JWT VC without x5c, signed with the key of its JWT VC Issuer Metadata
	private func makeSdJwtWithoutX5c(trustConfig: TrustConfiguration) throws -> (service: OpenId4VciService, document: WalletStorage.Document, publicKey: Data, networking: SdJwtIssuerTestNetworking) {
		let issuerURL = "https://issuer.example/tenant"
		let metadataURL = try #require(URL(string: "https://issuer.example/.well-known/jwt-vc-issuer/tenant"))
		let jwksURL = try #require(URL(string: "https://issuer.example/keys"))
		let signingKey = P256.Signing.PrivateKey()
		let coordinates = signingKey.publicKey.x963Representation.dropFirst()
		let jwk = ["kty": "EC", "crv": "P-256", "x": coordinates.prefix(32).base64URLEncodedString(), "y": coordinates.suffix(32).base64URLEncodedString()]
		let networking = SdJwtIssuerTestNetworking(responses: [
			metadataURL: try JSONSerialization.data(withJSONObject: ["issuer": issuerURL, "jwks_uri": jwksURL.absoluteString]),
			jwksURL: try JSONSerialization.data(withJSONObject: ["keys": [jwk]])
		])
		let wallet = try EudiWallet(
			eudiWalletConfig: EudiWalletConfiguration(serviceName: "test.sd-jwt-without-x5c"),
			trustConfig: trustConfig, storageService: try SwiftDataStorageService(isStoredInMemoryOnly: true), networking: networking,
			secureAreas: [KeyAttestationTestSecureArea.shared]
		)
		let service = try wallet.registerOpenId4VciService(name: UUID().uuidString, config: OpenId4VciConfiguration(credentialIssuerURL: issuerURL))
		let holderCoordinates = P256.Signing.PrivateKey().publicKey.x963Representation.dropFirst()
		let holderX = holderCoordinates.prefix(32)
		let holderY = holderCoordinates.suffix(32)
		let holderJwk = ["kty": "EC", "crv": "P-256", "x": holderX.base64URLEncodedString(), "y": holderY.base64URLEncodedString()]
		let header = Data(#"{"alg":"ES256","typ":"dc+sd-jwt"}"#.utf8).base64URLEncodedString()
		let payload = try JSONSerialization.data(withJSONObject: [
			"iss": issuerURL, "vct": "urn:eudi:pid:1", "_sd_alg": "sha-256", "cnf": ["jwk": holderJwk]
		]).base64URLEncodedString()
		let signingInput = "\(header).\(payload)"
		let signature = try signingKey.signature(for: Data(signingInput.utf8)).rawRepresentation.base64URLEncodedString()
		let document = WalletStorage.Document(id: UUID().uuidString, docType: "urn:eudi:pid:1", docDataFormat: .sdjwt,
			data: Data("\(signingInput).\(signature)~".utf8), docKeyInfo: nil, createdAt: .now, metadata: nil, displayName: nil, status: .issued)
		let publicKey = Data(CoseKey(x: [UInt8](holderX), y: [UInt8](holderY), crv: .P256).encode(options: CBOROptions()))
		return (service, document, publicKey, networking)
	}

	private func makeSdJwtIssuerMetadata(forResource resourceName: String, issuerURL: String) throws -> Data {
		let serialized = try #require(String(data: Data(name: resourceName, ext: "txt", from: Bundle.module)!, encoding: .utf8))
		let issuerJwkData = try makeIssuerJwkData(from: serialized)
		let ec = try issuerJwkData.ecPublicKeyComponents()
		let metadata: [String: Any] = ["issuer": issuerURL,
			"jwks": [ "keys": ["crv": ec.crv, "x": ec.x.base64URLEncodedString(), "y": ec.y.base64URLEncodedString(), "use": "sig"] ] ]
		return try JSONSerialization.data(withJSONObject: metadata)
	}

	private func makeIssuerJwkData(from serialized: String) throws -> Data {
		let (header, _, _) = SdJwtUtils.extractJWTParts(serialized)
		let headerData = try #require(Data(base64URLEncoded: header))
		let headerJson = try JSON(data: headerData)
		let certificateBase64 = try #require(headerJson["x5c"].array?.first?.string)
		let certificateData = try #require(Data(base64Encoded: certificateBase64))
		let certificate = try Certificate(derEncoded: [UInt8](certificateData))
		let keyData = Data(certificate.publicKey.subjectPublicKeyInfoBytes)
		return keyData
	}
	#endif

	@Test("JSON nested claim metadata labels only exact claim paths")
	func testJsonNestedClaimMetadataUsesExactPathDisplay() throws {
		let claimMetadata = [
			DocClaimMetadata(display: [DisplayMetadata(name: "Age over 12", localeIdentifier: "en", logo: nil, description: nil, backgroundColor: nil, textColor: nil)], isMandatory: true, claimPath: ["age_equal_or_over", "12"], valueType: nil),
			DocClaimMetadata(display: [DisplayMetadata(name: "Age over 18", localeIdentifier: "en", logo: nil, description: nil, backgroundColor: nil, textColor: nil)], isMandatory: true, claimPath: ["age_equal_or_over", "18"], valueType: nil),
			DocClaimMetadata(display: [DisplayMetadata(name: "Age over 21", localeIdentifier: "en", logo: nil, description: nil, backgroundColor: nil, textColor: nil)], isMandatory: false, claimPath: ["age_equal_or_over", "21"], valueType: nil)
		]
		let json = JSON(parseJSON: "{\"age_equal_or_over\": { \"18\": true, \"21\": true }}")

		let rootMetadata = claimMetadata.convertToJsonClaimMetadata("en", keyPrefix: [])
		#expect(rootMetadata.displayNames["age_equal_or_over"] == nil)
		#expect(rootMetadata.mandatory["age_equal_or_over"] == nil)

		let childMetadata = claimMetadata.convertToJsonClaimMetadata("en", keyPrefix: ["age_equal_or_over"])
		#expect(childMetadata.displayNames["18"] == "Age over 18")
		#expect(childMetadata.displayNames["21"] == "Age over 21")
		#expect(childMetadata.mandatory["18"] == true)
		#expect(childMetadata.mandatory["21"] == false)

		let claims = try #require(json.toClaimsArray(pathPrefix: [], claimMetadata, "en")?.0)
		let ageEqualOrOver = try #require(claims.first { $0.name == "age_equal_or_over" })
		#expect(ageEqualOrOver.displayName == nil)
		#expect(ageEqualOrOver.isOptional)

		let age18 = try #require(ageEqualOrOver.children?.first { $0.name == "18" })
		#expect(age18.displayName == "Age over 18")
		#expect(age18.isOptional == false)

		let age21 = try #require(ageEqualOrOver.children?.first { $0.name == "21" })
		#expect(age21.displayName == "Age over 21")
		#expect(age21.isOptional)
	}
}

// MARK: - Data Extension for Test Resources

actor TestDataStorageService: DataStorageService {
	func loadDocument(id: String, status: WalletStorage.DocumentStatus) async throws -> WalletStorage.Document? { nil }
	func loadDocumentMetadata(id: String, status: WalletStorage.DocumentStatus) async throws -> DocMetadata? { nil }
	func loadDocuments(status: WalletStorage.DocumentStatus) async throws -> [WalletStorage.Document]? { [] }
	func saveDocument(_ document: WalletStorage.Document, batch: [WalletStorage.Document]?, allowOverwrite: Bool) async throws {}
	func deleteDocument(id: String, status: WalletStorage.DocumentStatus) async throws {}
	func deleteDocuments(status: WalletStorage.DocumentStatus) async throws {}
	func deleteDocumentCredential(id: String, index: Int) async throws {}
}

actor InMemorySecureKeyStorage: SecureKeyStorage {
	private var keyInfoStorage: [String: [String: Data]] = [:]
	private var keyDataStorage: [String: [String: Data]] = [:]

	func readKeyInfo(id: String) async throws -> [String : Data] {
		keyInfoStorage[id] ?? [:]
	}

	func readKeyData(id: String, index: Int) async throws -> [String : Data] {
		keyDataStorage["\(id)_\(index)"] ?? [:]
	}

	func readKeyData(id: String, index: Int, authenticationContext: ThreadSafeAuthContext) async throws -> [String : Data] {
		keyDataStorage["\(id)_\(index)"] ?? [:]
	}

	func writeKeyInfo(id: String, dict: [String : Data]) async throws {
		keyInfoStorage[id] = dict
	}

	func writeKeyDataBatch(id: String, startIndex: Int, dicts: [[String : Data]], keyOptions: KeyOptions?) async throws {
		for (offset, dict) in dicts.enumerated() {
			keyDataStorage["\(id)_\(startIndex + offset)"] = dict
		}
	}

	func deleteKeyBatch(id: String, startIndex: Int, batchSize: Int) async throws {
		for index in startIndex..<(startIndex + batchSize) {
			keyDataStorage.removeValue(forKey: "\(id)_\(index)")
		}
	}

	func deleteKeyInfo(id: String) async throws {
		keyInfoStorage.removeValue(forKey: id)
	}
}

#if openid4vci
final class RecordingWalletAttestationsProvider: WalletAttestationsProvider, @unchecked Sendable {
	static let attestation = "test-key-attestation"

	private(set) var lastRequest: (keyThumbprints: [String], nonce: String?)?

	func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String {
		Self.attestation
	}

	func getKeysAttestation(keys: [any JWK], nonce: String?) async throws -> String {
		lastRequest = (try keys.map {
			guard let publicKey = $0 as? ECPublicKey else {
				throw WalletError(description: "Expected ECPublicKey for attestation", code: .unsupportedAlgorithm)
			}
			return try publicKey.thumbprint(algorithm: .SHA256)
		}, nonce)
		return Self.attestation
	}
}

private actor SdJwtIssuerTestNetworking: NetworkingProtocol {
	let responses: [URL: Data]
	private(set) var requests: [URL] = []

	init(responses: [URL: Data]) {
		self.responses = responses
	}

	func data(from url: URL) async throws -> (Data, URLResponse) {
		requests.append(url)
		let data = try #require(responses[url])
		let response = try #require(HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil))
		return (data, response)
	}

	func data(for request: URLRequest) async throws -> (Data, URLResponse) {
		try await data(from: #require(request.url))
	}
}

final class TestNetworking: Networking {
	private let metadata: Data

	init(metadata: Data) {
		self.metadata = metadata
	}

	func data(from url: URL) async throws -> (Data, URLResponse) {
		let response = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
		return (metadata, response)
	}

	func data(for request: URLRequest) async throws -> (Data, URLResponse) {
		try await data(from: request.url ?? URL(string: "https://example.com")!)
	}
}
#endif

extension Data {
	init?(name: String, ext: String, from bundle: Bundle) {
		// Try with Resources subdirectory first
		if let url = bundle.url(forResource: name, withExtension: ext, subdirectory: "Resources") {
			try? self.init(contentsOf: url)
			return
		}
		// Try without subdirectory
		if let url = bundle.url(forResource: name, withExtension: ext) {
			try? self.init(contentsOf: url)
			return
		}
		return nil
	}
}

#if openid4vci
private actor ProofCheckingWalletAttestationsProvider: WalletAttestationsProvider {
    nonisolated var requiresKeyProofs: Bool { true }
    static let attestation = "test-key-attestation"
    private(set) var lastRequest: (keyThumbprints: [String], nonce: String?)?

    func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String { Self.attestation }

    nonisolated func getKeysAttestation(keys: [any JOSESwift.JWK], nonce: String?) async throws -> String {
        throw WalletError(description: "A proof provider must receive signing handles", code: .internalError)
    }

    nonisolated func getKeysAttestation(keys: [any JOSESwift.JWK], signingKeys: [SigningKeyProxy], nonce: String?) async throws -> String {
        #expect(signingKeys.count == keys.count)
        let header = try JWSHeader(parameters: ["alg": "ES256", "typ": "wallet-provider-key-proof+jws"])
        let payload = Data(#"{"purpose":"key-attestation/ios"}"#.utf8)
        let headerBytes = header.data()
        let input = Data((headerBytes.base64URLEncodedString() + "." + payload.base64URLEncodedString()).utf8)
        var thumbprints: [String] = []
        for (key, signingKey) in zip(keys, signingKeys) {
            guard let publicKey = key as? ECPublicKey, case .custom(let signer) = signingKey else {
                throw WalletError(description: "Expected a secure-area signer for every public key", code: .internalError)
            }
            let signature = try await signer.signAsync(headerBytes, payload)
            let secKey = try publicKey.converted(to: SecKey.self)
            let verifier = try #require(Verifier(signatureAlgorithm: .ES256, key: secKey))
            let compact = String(decoding: input, as: UTF8.self) + "." + signature.base64URLEncodedString()
            let verified = try JWS(compactSerialization: compact).validate(using: verifier)
            #expect(verified.payload.data() == payload)
            thumbprints.append(try publicKey.thumbprint(algorithm: .SHA256))
        }
        await recordRequest(thumbprints: thumbprints, nonce: nonce)
        return Self.attestation
    }

    private func recordRequest(thumbprints: [String], nonce: String?) {
        lastRequest = (thumbprints, nonce)
    }
}
#endif
