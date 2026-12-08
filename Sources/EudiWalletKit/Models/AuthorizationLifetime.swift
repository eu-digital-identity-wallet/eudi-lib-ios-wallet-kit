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
import OpenID4VCI

/// The lifetime of the authorization behind a document's refresh token.
///
/// `issuedAt` is when the token response of the authorization was received, and `expiresAt` is that time plus
/// the issuer's `authorization_expires_in`, if it sent one. Both are kept when the document is reissued, or a deferred
/// credential is fetched, with refreshed tokens; only a new authorization replaces them.
public struct AuthorizationLifetime: Codable, Sendable, Equatable {
	public let issuedAt: Date
	public let expiresAt: Date?

	public init(issuedAt: Date, expiresAt: Date?) {
		self.issuedAt = issuedAt
		self.expiresAt = expiresAt
	}

	init?(authorized: AuthorizedRequest) {
		guard let refreshToken = authorized.refreshToken, refreshToken.refreshToken != nil else { return nil }
		let issuedAt = Date(timeIntervalSinceReferenceDate: authorized.timeStamp)
		self.init(issuedAt: issuedAt, expiresAt: refreshToken.authorizationExpiresIn.map { issuedAt.addingTimeInterval($0) })
	}
}

/// Where the ``AuthorizationLifetime`` stored with a document comes from.
enum AuthorizationLifetimeSource: Sendable {
	/// The tokens come from a new authorization, which starts a new lifetime.
	case authorization
	/// The tokens were refreshed, so the lifetime of the authorization they were refreshed from is kept.
	/// `nil` when that authorization was stored without one.
	case inherited(AuthorizationLifetime?)

	func lifetime(for authorized: AuthorizedRequest) -> AuthorizationLifetime? {
		switch self {
		case .authorization: AuthorizationLifetime(authorized: authorized)
		case .inherited(let lifetime): lifetime
		}
	}
}
#endif
