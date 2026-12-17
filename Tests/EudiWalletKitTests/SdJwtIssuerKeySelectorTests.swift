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

import Testing
import Foundation
import struct JSONWebKey.JWK
@testable import EudiWalletKit

@Suite struct SdJwtIssuerKeySelectorTests {
	let sig = JWK(keyType: .ellipticCurve, publicKeyUse: .signature, keyID: "sig", curve: .p256, x: Data([1]), y: Data([2]))
	let enc = JWK(keyType: .ellipticCurve, publicKeyUse: .encryption, keyID: "enc", curve: .p256, x: Data([3]), y: Data([4]))

	@Test func kidSelectsTheMatchingKey() throws {
		#expect(try SdJwtIssuerKeySelector.select(from: [enc, sig], keyID: "sig", headerKey: nil).keyID == "sig")
	}

	@Test func kidPointingAtAnEncryptionKeyFails() {
		#expect(throws: WalletError.self) { try SdJwtIssuerKeySelector.select(from: [sig, enc], keyID: "enc", headerKey: nil) }
	}

	@Test func unknownKidFails() {
		#expect(throws: WalletError.self) { try SdJwtIssuerKeySelector.select(from: [sig, enc], keyID: "other", headerKey: nil) }
	}

	@Test func noKidPicksTheOnlySigningKey() throws {
		#expect(try SdJwtIssuerKeySelector.select(from: [sig, enc], keyID: nil, headerKey: nil).keyID == "sig")
	}

	@Test func noKidWithTwoSigningKeysFails() {
		var second = sig
		second.keyID = "sig2"
		second.x = Data([9])
		#expect(throws: WalletError.self) { try SdJwtIssuerKeySelector.select(from: [sig, second, enc], keyID: nil, headerKey: nil) }
	}

	@Test func headerKeyNarrowsTheChoice() throws {
		var second = sig
		second.keyID = "sig2"
		second.x = Data([9])
		var header = second
		header.keyID = nil
		#expect(try SdJwtIssuerKeySelector.select(from: [sig, second, enc], keyID: nil, headerKey: header).keyID == "sig2")
	}

	@Test func headerKeyNotInMetadataFails() {
		let foreign = JWK(keyType: .ellipticCurve, curve: .p256, x: Data([7]), y: Data([8]))
		#expect(throws: WalletError.self) { try SdJwtIssuerKeySelector.select(from: [sig, enc], keyID: nil, headerKey: foreign) }
	}
}
