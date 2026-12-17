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

#if openid4vci
import Foundation
import Testing
import WalletStorage
@testable import EudiWalletKit

@Suite("Deferred issuance interval")
struct DeferredIssuanceIntervalTests {
	private static func document(model: String, status: WalletStorage.DocumentStatus = .deferred) -> WalletStorage.Document {
		WalletStorage.Document(docType: "eu.europa.ec.eudi.pid.1", docDataFormat: .sdjwt, data: Data(model.utf8), docKeyInfo: nil, createdAt: nil, metadata: nil, displayName: nil, status: status)
	}

	private static let model = """
	{"deferredCredentialEndpoint": "https://issuer.example.com/deferred", "transactionId": {"value": "tx-1"}, "publicKeys": [], "timeStamp": 0
	"""

	@Test("a deferred document returns the interval of the issuer")
	func returnsInterval() {
		#expect(Self.document(model: Self.model + #", "interval": 5}"#).deferredIssuanceInterval == 5)
	}

	@Test("a deferred document stored without an interval returns nil")
	func olderDocumentHasNoInterval() {
		#expect(Self.document(model: Self.model + "}").deferredIssuanceInterval == nil)
	}

	@Test("a document that is not deferred returns nil")
	func issuedDocumentHasNoInterval() {
		#expect(Self.document(model: Self.model + #", "interval": 5}"#, status: .issued).deferredIssuanceInterval == nil)
	}
}
#endif
