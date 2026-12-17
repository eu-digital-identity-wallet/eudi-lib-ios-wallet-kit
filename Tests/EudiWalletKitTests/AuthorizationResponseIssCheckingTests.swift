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
import MdocDataModel18013
import OpenID4VCI
import Testing
@testable import EudiWalletKit

@Suite("Authorization response iss checking")
struct AuthorizationResponseIssCheckingTests {
    @Test("Uses .never by default")
    func defaultPolicyIsNever() async throws {
        let config = try await OpenId4VciConfiguration(credentialIssuerURL: nil, clientId: "wallet")
            .toOpenId4VCIConfig(credentialIssuerId: "https://issuer.example.com", clientAttestationPopSigningAlgValuesSupported: nil, context: ThreadSafeAuthContext())
        #expect(config.authResponseIssChecking == .never)
    }

    @Test("Gives the iss policy to the OpenID4VCI configuration", arguments: [AuthorizationResponseIssChecking.never, .ifSupported, .required])
    func passesPolicy(_ policy: AuthorizationResponseIssChecking) async throws {
        let config = try await OpenId4VciConfiguration(credentialIssuerURL: nil, clientId: "wallet", authResponseIssChecking: policy)
            .toOpenId4VCIConfig(credentialIssuerId: "https://issuer.example.com", clientAttestationPopSigningAlgValuesSupported: nil, context: ThreadSafeAuthContext())
        #expect(config.authResponseIssChecking == policy)
    }
}
#endif
