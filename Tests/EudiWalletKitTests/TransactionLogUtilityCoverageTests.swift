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
import MdocDataModel18013
import MdocDataTransfer18013
import Testing
import eudi_lib_sdjwt_swift
@testable import EudiWalletKit

@Suite("Transaction log utility coverage")
struct TransactionLogUtilityCoverageTests {
    @Test("Maps qualified identifiers and rejects values without recognized prefixes")
    func qualifiedIdentifierMappings() {
        #expect(TransactionLogUtils.toQualifiedIdentifier("LEI-123") == .init(type: QualifiedIdentifier.lei, value: "123"))
        #expect(TransactionLogUtils.toQualifiedIdentifier("vat-GB123") == .init(type: QualifiedIdentifier.vatin, value: "GB123"))
        #expect(TransactionLogUtils.toQualifiedIdentifier("NTR-DE-456") == .init(type: QualifiedIdentifier.euid, value: "DE-456"))
        #expect(TransactionLogUtils.toQualifiedIdentifier("EOR-789") == .init(type: QualifiedIdentifier.eori, value: "789"))
        #expect(TransactionLogUtils.toQualifiedIdentifier("EXC-101") == .init(type: QualifiedIdentifier.excise, value: "101"))
        #expect(TransactionLogUtils.toQualifiedIdentifier("unknown-123") == nil)
        #expect(TransactionLogUtils.toQualifiedIdentifier("LEI") == nil)
        #expect(TransactionLogUtils.toQualifiedIdentifier("VAT-") == nil)
    }

    @Test("Builds registration party details from legal, personal, and fallback names")
    func registeredPartyFields() {
        let legal = WrpRegistrationPolicy(
            entitlements: [IssuerEntitlements.nonQEaa], sub: "LEI-123", country: "BE", credentials: [],
            purpose: [.init(lang: "en", value: "Access")], srvDescriptions: [[.init(lang: "fr", value: "Service")]],
            supportURI: "https://support.example", name: "Fallback Name", infoURI: "https://info.example",
            subLn: "Example Legal Entity"
        )
        #expect(TransactionLogUtils.interactingPartyName(legal) == "Example Legal Entity")
        #expect(TransactionLogUtils.interactingPartyContact(legal) == ["BE", "https://support.example", "https://info.example"])
        #expect(TransactionLogUtils.transactionPurposes(legal)?.map(\.content) == ["Access", "Service"])
        #expect(TransactionLogUtils.interactingPartyType(legal) == IssuerProviderType.nonQEaaProvider.rawValue)

        let personal = WrpRegistrationPolicy(sub: "subject", credentials: [], subGn: "Ada", subFn: "Lovelace")
        #expect(TransactionLogUtils.interactingPartyName(personal) == "Ada Lovelace")
        let displayFallback = WrpRegistrationPolicy(sub: "subject", credentials: [], name: "Registered display name")
        #expect(TransactionLogUtils.interactingPartyName(displayFallback) == "Registered display name")
        #expect(TransactionLogUtils.interactingPartyName(WrpRegistrationPolicy(sub: "subject", credentials: [])) == nil)
        #expect(TransactionLogUtils.interactingPartyContact(WrpRegistrationPolicy(sub: "subject", credentials: [])) == nil)
        #expect(TransactionLogUtils.transactionPurposes(WrpRegistrationPolicy(sub: "subject", credentials: [])) == nil)
        #expect(TransactionLogUtils.interactingPartyType(nil) == nil)

        for (entitlement, expectedType) in [
            (IssuerEntitlements.pid, IssuerProviderType.pidProvider),
            (IssuerEntitlements.qeaa, IssuerProviderType.qeaaProvider),
            (IssuerEntitlements.pubEaa, IssuerProviderType.pubEaaProvider)
        ] {
            let policy = WrpRegistrationPolicy(entitlements: [entitlement], sub: "subject", credentials: [])
            #expect(TransactionLogUtils.interactingPartyType(policy) == expectedType.rawValue)
        }
    }

    @Test("Merges CBOR request claims deterministically and removes duplicate paths")
    func mergesCborRequestClaims() {
        let path = MdocDataModel18013.ClaimPath([.claim(name: "ns"), .claim(name: "family_name")])
        let items: RequestItems = [
            "document-b": ["z-ns": [RequestItem(elementPath: ["claim"])], "a-ns": [RequestItem(elementPath: ["name"])]],
            "document-a": ["ns": [RequestItem(elementPath: ["family_name"]), RequestItem(elementPath: ["family_name"])]]
        ]
        let merged = TransactionLogUtils.parseCborClaims(items, idsToDocTypes: ["document-a": "pid", "document-b": "mdl"])
        #expect(merged.map(\.credentialIdentifier) == ["mdl", "pid"])
        #expect(merged.first?.claims == [
            MdocDataModel18013.ClaimPath([.claim(name: "a-ns"), .claim(name: "name")]),
            MdocDataModel18013.ClaimPath([.claim(name: "z-ns"), .claim(name: "claim")])
        ])
        #expect(merged.last?.claims == [path])
    }

    @Test("Logs only disclosed SD-JWT claim paths")
    func parsesPresentedSdJwtClaims() throws {
        let data = try #require(Data(name: "sjwt-pid-de", ext: "txt", from: Bundle.module))
        let token = try #require(String(data: data, encoding: .utf8)).trimmingCharacters(in: .whitespacesAndNewlines)
        let signed = try CompactParser().getSignedSdJwt(serialisedString: token)
        let claims = try TransactionLogUtils.parsePresentedClaims(signed, docType: "pid")
        #expect(claims.count == 1)
        #expect(claims.first?.credentialIdentifier == "pid")
        #expect(claims.first?.claims.isEmpty == false)
    }

    @Test("Drops structural SD-JWT claims such as cnf, status and iss from the presented claims")
    func dropsStructuralSdJwtClaims() throws {
        let data = try #require(Data(name: "sjwt-pid-de", ext: "txt", from: Bundle.module))
        let token = try #require(String(data: data, encoding: .utf8)).trimmingCharacters(in: .whitespacesAndNewlines)
        let signed = try CompactParser().getSignedSdJwt(serialisedString: token)
        let paths = try #require(TransactionLogUtils.parsePresentedClaims(signed, docType: "pid").first).claims
        let firstNames = Set(paths.compactMap { path -> String? in
            guard case .claim(let name) = path.value.first else { return nil }
            return name
        })
        #expect(firstNames.isDisjoint(with: TransactionLogUtils.structuralSdJwtClaims))
        #expect(paths.contains(MdocDataModel18013.ClaimPath([.claim(name: "age_equal_or_over"), .arrayElement(index: 18)])))
        #expect(paths.contains(MdocDataModel18013.ClaimPath([.claim(name: "family_name")])))
    }

    @Test("Keeps a nested user claim whose name equals a structural claim")
    func keepsNestedClaimNamedLikeStructuralClaim() throws {
        let disclosure = Self.base64URL(Data(#"["salt","given_name","Erika"]"#.utf8))
        let digest = Self.base64URL(Data(SHA256.hash(data: Data(disclosure.utf8))))
        let header = Self.base64URL(Data(#"{"alg":"ES256","typ":"dc+sd-jwt"}"#.utf8))
        let payload = Self.base64URL(Data("""
        {"_sd":["\(digest)"],"_sd_alg":"sha-256","iss":"https://issuer.example","vct":"urn:example",\
        "cnf":{"jwk":{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}},"address":{"x":"1","iss":"2"}}
        """.utf8))
        let signed = try CompactParser().getSignedSdJwt(serialisedString: "\(header).\(payload).AA~\(disclosure)~")
        let paths = try #require(TransactionLogUtils.parsePresentedClaims(signed, docType: "urn:example").first).claims
        #expect(Set(paths) == [
            MdocDataModel18013.ClaimPath([.claim(name: "given_name")]),
            MdocDataModel18013.ClaimPath([.claim(name: "address"), .claim(name: "x")]),
            MdocDataModel18013.ClaimPath([.claim(name: "address"), .claim(name: "iss")])
        ])
    }

    private static func base64URL(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
