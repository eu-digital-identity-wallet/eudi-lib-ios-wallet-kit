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
import Testing
import Foundation
import OpenID4VCI
import MdocDataModel18013
import WalletStorage
@testable import EudiWalletKit

@Suite("Authorization lifetime")
struct AuthorizationLifetimeTests {

	private static let authorizedAt: TimeInterval = 800_000_000
	private static let refreshedAt: TimeInterval = 800_500_000

	private func authorized(refreshToken: String? = "refresh", authorizationExpiresIn: TimeInterval? = 86_400, timeStamp: TimeInterval = authorizedAt) throws -> AuthorizedRequest {
		AuthorizedRequest(
			accessToken: try IssuanceAccessToken(accessToken: "access", tokenType: .dpop, expiresIn: 300),
			refreshToken: try IssuanceRefreshToken(refreshToken: refreshToken, authorizationExpiresIn: authorizationExpiresIn),
			credentialIdentifiers: nil,
			timeStamp: timeStamp,
			dPopNonce: nil,
			grantType: nil
		)
	}

	private func storedMetadata(_ data: AuthorizedRequestData) throws -> DocMetadata {
		DocMetadata(credentialIssuerIdentifier: "https://issuer.example", configurationIdentifier: "pid", docType: "urn:eudi:pid:1",
			display: nil, issuerDisplay: nil, claims: nil, authorizedRequestData: try JSONEncoder().encode(data), keyOptions: nil, credentialOptions: nil)
	}

	@Test func startsAtTheTokenResponseAndEndsAfterTheAuthorizationExpiry() throws {
		let metadata = try storedMetadata(AuthorizedRequestData(from: authorized()))

		let issuedAt = Date(timeIntervalSinceReferenceDate: Self.authorizedAt)
		#expect(metadata.storedAuthorizationLifetime == AuthorizationLifetime(issuedAt: issuedAt, expiresAt: issuedAt.addingTimeInterval(86_400)))
	}

	@Test func hasNoExpiryWhenTheIssuerSendsNoAuthorizationExpiry() throws {
		let lifetime = AuthorizedRequestData(from: try authorized(authorizationExpiresIn: nil)).authorizationLifetime

		#expect(lifetime == AuthorizationLifetime(issuedAt: Date(timeIntervalSinceReferenceDate: Self.authorizedAt), expiresAt: nil))
	}

	@Test func hasNoLifetimeWithoutARefreshToken() throws {
		#expect(AuthorizedRequestData(from: try authorized(refreshToken: nil)).authorizationLifetime == nil)
	}

	@Test func refreshedTokensKeepTheLifetimeOfTheAuthorizationTheyWereRefreshedFrom() throws {
		let original = try storedMetadata(AuthorizedRequestData(from: authorized()))
		let refreshed = try authorized(authorizationExpiresIn: nil, timeStamp: Self.refreshedAt)

		let data = AuthorizedRequestData(from: refreshed, lifetimeSource: .inherited(original.storedAuthorizationLifetime))

		#expect(data.timeStamp == Self.refreshedAt)
		#expect(data.authorizationLifetime == original.storedAuthorizationLifetime)
	}

	@Test func refreshedTokensDoNotStartALifetimeWhenTheStoredAuthorizationHadNone() throws {
		let refreshed = try authorized(timeStamp: Self.refreshedAt)

		#expect(AuthorizedRequestData(from: refreshed, lifetimeSource: .inherited(nil)).authorizationLifetime == nil)
	}

	@Test func authorizationStoredBeforeLifetimesWereKeptStillDecodes() throws {
		var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(AuthorizedRequestData(from: authorized()))) as? [String: Any])
		json.removeValue(forKey: "authorizationLifetime")
		let legacy = try JSONSerialization.data(withJSONObject: json)

		let decoded = try JSONDecoder().decode(AuthorizedRequestData.self, from: legacy)

		#expect(decoded.timeStamp == Self.authorizedAt)
		#expect(decoded.authorizationLifetime == nil)
	}

	@Test func documentWithoutStoredAuthorizationHasNoLifetime() {
		let metadata = DocMetadata(credentialIssuerIdentifier: "https://issuer.example", configurationIdentifier: "pid", docType: "urn:eudi:pid:1",
			display: nil, issuerDisplay: nil, claims: nil, authorizedRequestData: nil, keyOptions: nil, credentialOptions: nil)

		#expect(metadata.storedAuthorizationLifetime == nil)
	}
}
#endif
