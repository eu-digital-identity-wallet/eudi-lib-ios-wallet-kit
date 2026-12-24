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
import Testing
import SwiftCBOR
import MdocDataModel18013
import MdocSecurity18013
import protocol OpenID4VP.Networking
@testable import EudiWalletKit

enum PresentationTestFixtures {
    static func pid(publicKey: CoseKey, heldVct: String) throws -> Data {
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
        // Synthetic stored credential: retain the fixture's disclosures, but bind it to
        // our holder key. Request reception does not reverify the issuer signature.
        payload["vct"] = heldVct
        payload["cnf"] = ["jwk": jwk]
        jwt[1] = try JSONSerialization.data(withJSONObject: payload).base64URLEncodedString()
        parts[0] = jwt.joined(separator: ".")
        return Data(parts.joined(separator: "~").utf8)
    }

    static func mdl(publicKey: CoseKey, authorization: KeyAuthorizations? = nil) throws -> IssuerSigned {
        let source = try #require(Data(name: "mdoc-mdl", ext: "txt", from: Bundle.module))
        let bytes = try #require(Data(base64URLEncoded: String(decoding: source, as: UTF8.self).filter { !$0.isWhitespace }))
        let original = try IssuerSigned(data: Array(bytes))
        // Synthetic issuer fixture: replace only the device key/authorizations. This test
        // exercises holder signing and dispatch, not issuer signature verification.
        guard case .map(var msoMap) = original.issuerAuth.mso.toCBOR(options: CBOROptions()) else { throw CocoaError(.coderInvalidValue) }
        msoMap[.utf8String("deviceKeyInfo")] = DeviceKeyInfo(deviceKey: publicKey, keyAuthorizations: authorization).toCBOR(options: CBOROptions())
        let mso = try MobileSecurityObject(cbor: .map(msoMap))
        let auth = IssuerAuth(mso: mso, msoRawData: CBOR.map(msoMap).taggedEncoded.encode(), verifyAlgorithm: original.issuerAuth.verifyAlgorithm,
            signature: original.issuerAuth.signature, x5chain: original.issuerAuth.x5chain, statusList: nil)
        return IssuerSigned(issuerNameSpaces: original.issuerNameSpaces, issuerAuth: auth)
    }
}

actor PresentationTestNetwork: Networking {
    var bodies: [String] = []
    func data(from url: URL) async throws -> (Data, URLResponse) { throw URLError(.unsupportedURL) }
    func data(for request: URLRequest) async throws -> (Data, URLResponse) {
        bodies.append(String(decoding: request.httpBody ?? Data(), as: UTF8.self))
        return (Data("{}".utf8), HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
    }
}
#endif
