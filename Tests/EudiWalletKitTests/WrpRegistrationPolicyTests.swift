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

import Foundation
import Testing
@testable import EudiWalletKit

struct WrpRegistrationPolicyTests {
    @Test("Decode base64url registration certificate and print srv_description")
    func decodeRegistrationCertificate() throws {
        let url = try #require(Bundle.module.url(forResource: "test_reg_cert", withExtension: "txt"))
        let encoded = try String(contentsOf: url, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let data = try #require(Data(base64urlEncoded: encoded))
        let policy = try JSONDecoder().decode(WrpRegistrationPolicy.self, from: data)
        let descriptions = try #require(policy.srvDescription)

        #expect(descriptions == [PolicyPurpose(lang: "en", value: "Verifier DEV")])
        for description in descriptions {
            print("srv_description [\(description.lang)]: \(description.value)")
        }
    }

    @Test("Decode a registration certificate that has no srv_description")
    func decodeRegistrationCertificateWithoutServiceDescription() throws {
        let data = Data(#"{"sub": "registered-party", "credentials": []}"#.utf8)
        let policy = try JSONDecoder().decode(WrpRegistrationPolicy.self, from: data)

        #expect(policy.sub == "registered-party")
        #expect(policy.srvDescription == nil)
    }
}
