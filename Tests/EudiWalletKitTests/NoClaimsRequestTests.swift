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

#if openid4vp
import Foundation
import Testing
import MdocDataModel18013
import MdocDataTransfer18013
import MdocSecurity18013
import SwiftCBOR
import eudi_lib_sdjwt_swift
@testable import EudiWalletKit

/// OpenID4VP 1.0 section 6.4.1: a credential query without claims requests no selectively disclosable claims.
@Suite("Credential request without claims")
struct NoClaimsRequestTests {
	@Test("An mdoc request without items selects no elements")
	func mdocRequestWithoutItems() throws {
		let fixture = try #require(Data(name: "mdoc-mdl", ext: "txt", from: Bundle.module))
		let text = try #require(String(data: fixture, encoding: .utf8)).trimmingCharacters(in: .whitespacesAndNewlines)
		let issuerSigned = try IssuerSigned(data: [UInt8](try #require(Data(base64urlEncoded: text))))
		let claim = DocClaim(name: "family_name", path: ["org.iso.18013.5.1", "family_name"], dataValue: .string("Doe"), stringValue: "Doe")
		let elements = issuerSigned.extractMsoMdocElements(docId: "doc", docType: issuerSigned.issuerAuth.mso.docType, displayName: nil, docClaims: [claim], itemsRequested: [:])
		#expect(elements.nameSpacedElements.isEmpty)
		#expect(DocElements.msoMdoc(elements).selectedItemsDictionary.isEmpty)
	}

	@Test("An SD-JWT request without items selects no claims")
	func sdJwtRequestWithoutItems() throws {
		let data = try #require(Data(name: "sjwt-pid-python", ext: "txt", from: Bundle.module))
		let sdJwt = try CompactParser().getSignedSdJwt(serialisedString: try #require(String(data: data, encoding: .utf8)))
		let elements = try #require(sdJwt.extractSdJwtElements(docId: "doc", vct: "urn:eudi:pid:1", displayName: nil, docClaims: [], itemsRequested: [:]))
		#expect(elements.sdJwtElements.isEmpty)
		#expect(DocElements.sdJwt(elements).selectedItemsDictionary[""]?.isEmpty == true)
	}

	@MainActor
	@Test("Type-only DCQL returns the credential without optional data", arguments: [DocDataFormat.sdjwt, .cbor])
	func typeOnlyPresentation(format: DocDataFormat) async throws {
		let id = UUID().uuidString
		let area = KeyAttestationTestSecureArea.shared
		SecureAreaRegistry.shared.register(secureArea: area)
		let keys = try await area.createKeyBatch(id: id, credentialOptions: .init(credentialPolicy: .rotateUse, batchSize: 1),
			keyOptions: .init(curve: .P256))
		let key = try #require(keys.first)
		let data: Data
		let info: DocPresentInfo
		let query: String
		if format == .sdjwt {
			let vct = "urn:eudi:pid:1"
			query = #"{"credentials":[{"id":"credential","format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]}}]}"#
			data = try PresentationTestFixtures.pid(publicKey: key, heldVct: vct)
			let jwt = try CompactParser().getSignedSdJwt(serialisedString: String(decoding: data, as: UTF8.self))
			#expect(!jwt.disclosures.isEmpty)
			info = DocPresentInfo(docType: vct, secureAreaName: KeyAttestationTestSecureArea.name, docDataFormat: format, displayName: "PID",
				docClaims: [], typedData: .sdJwt(jwt))
		} else {
			query = #"{"credentials":[{"id":"credential","format":"mso_mdoc","meta":{"doctype_value":"org.iso.18013.5.1.mDL"}}]}"#
			let mdl = try PresentationTestFixtures.mdl(publicKey: key)
			#expect(mdl.issuerNameSpaces?.nameSpaces.values.contains { !$0.isEmpty } == true)
			data = Data(mdl.encode(options: CBOROptions()))
			info = DocPresentInfo(docType: mdl.issuerAuth.mso.docType, secureAreaName: KeyAttestationTestSecureArea.name, docDataFormat: format,
				displayName: "Driving licence", docClaims: [], typedData: .msoMdoc(mdl))
		}

		var url = URLComponents(string: "openid4vp://authorize")!
		url.queryItems = [
			.init(name: "client_id", value: "redirect_uri:https://example.org/response"),
			.init(name: "response_uri", value: "https://example.org/response"),
			.init(name: "response_type", value: "vp_token"), .init(name: "response_mode", value: "direct_post"),
			.init(name: "nonce", value: "nonce"), .init(name: "dcql_query", value: query)
		]
		#if canImport(EudiEtsi1196x2)
		let trust = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
		#else
		let trust = TrustConfiguration(rootIaca: [])
		#endif
		let keyInfo = DocKeyInfo(secureAreaName: KeyAttestationTestSecureArea.name, batchSize: 1, credentialPolicy: .rotateUse)
		// An expired credential can still have type metadata, but no transferable data.
		let parameters = InitializeTransferData(dataFormats: [id: format.rawValue, "expired": format.rawValue], documentData: [id: data],
			documentKeyIndexes: [id: 0], docMetadata: [:], docDisplayNames: [:], docKeyInfos: [id: keyInfo.toData()],
			trustValidator: trust.accessTrustManager, deviceAuthMethod: "deviceSignature", idsToDocTypes: [id: info.docType, "expired": info.docType],
			hashingAlgs: [id: "sha-256"], bleTransferMode: .server)
		let network = PresentationTestNetwork()
		let service = try await OpenId4VpService(parameters: parameters, qrCode: Data(url.string!.utf8),
			openID4VpConfig: .init(validateRegistrationCertificate: false), networking: network,
			trustConfig: trust, wrpRegistrationValidator: .init(trustConfig: trust))
		let session = PresentationSession(presentationService: service, docIdToPresentInfo: [id: info],
			documentKeyIndexes: [id: 0], userAuthenticationRequired: false, localAuthenticationContext: ThreadSafeAuthContext())
		_ = try #require(await session.receiveRequest())
		#expect(session.uiError == nil)
		#expect(session.status == .requestReceived)
		let option = try #require(session.disclosedDocumentSets.first)
		#expect(option.docElements.map(\.docId) == [id])
		let selection = try #require(option.credentialSelections.first)
		#expect(selection.credentialId == id)
		#expect(selection.claimQueries.isEmpty)
		let selected = option.docElements.items
		#expect(selected[id]?.values.allSatisfy { $0.isEmpty } == true)
		try await session.sendResponse(userAccepted: true, itemsToSend: selected, requestName: option.requestName)
		#expect(session.status == .responseSent)
		try await area.deleteKeyBatch(id: id, startIndex: 0, batchSize: 1)
		try await area.deleteKeyInfo(id: id)

		let body = try #require(await network.bodies.first)
		let fields = URLComponents(string: "https://example.org/?" + body)?.queryItems
		let vp = try #require(fields?.first { $0.name == "vp_token" }?.value)
		let tokens = try JSONDecoder().decode([String: [String]].self, from: Data(vp.utf8))
		#expect(tokens.count == 1)
		#expect(tokens["credential"]?.count == 1)
		let token = try #require(tokens["credential"]?.first)
		if format == .sdjwt {
			let presented = try CompactParser().getSignedSdJwt(serialisedString: token)
			#expect(presented.jwt.compactSerialization == String(decoding: data, as: UTF8.self).components(separatedBy: "~").first)
			#expect(presented.kbJwt != nil)
			#expect(presented.disclosures.isEmpty)
		} else {
			let response = try DeviceResponse(data: Array(try #require(Data(base64URLEncoded: token))))
			#expect(response.documents?.count == 1)
			let document = try #require(response.documents?.first)
			#expect(document.docType == info.docType)
			#expect(document.issuerSigned.issuerNameSpaces?.nameSpaces.isEmpty ?? true)
			let signed = document.deviceSigned.toCBOR(options: CBOROptions())
			let bytes = try #require(signed[.utf8String("nameSpaces")]?.decodeTaggedBytes())
			#expect(try CBOR.decode(bytes) == .map([:]))
		}
	}
}
#endif
