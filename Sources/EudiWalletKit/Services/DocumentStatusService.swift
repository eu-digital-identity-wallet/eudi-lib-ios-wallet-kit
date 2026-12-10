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
import MdocDataModel18013
import MdocSecurity18013
import Security
import StatiumSwift
import SwiftCBOR
import JSONWebSignature
import Logging
import SensitivityAttribute
import struct MdocDataModel18013.StatusList

public actor DocumentStatusService {
	let statusList: StatusList
	let owner: StatusListOwner?
	/// Trust configuration used to validate the status-list token certificate chain.
	public let trustConfig: TrustConfiguration
	let dateProvider: @Sendable () -> Date
	/// Reuses verified tokens until their `ttl` or `exp` ends. Nil fetches the token on each check.
	let cache: StatusListTokenCache?
	/// Networking for status list requests.
	let networkingService: any NetworkingServiceType
	private static let logger = Logger(label: "DocumentStatusService")

	/// Supplies a fresh validation time for each status check by default.
	/// Provide `owner` to select the ETSI status-signing context. Missing or unmapped owners
	/// cannot establish ETSI trust and fail when `statusTrustPolicy` is `.enforce`.
	/// Provide `networkingService` to use other session settings, for example `NetworkingService(configuration:)`
	/// with a shorter request timeout. Defaults to Statium's `NetworkingService()`.
	public init(statusList: StatusList, dateProvider: @escaping @Sendable () -> Date = { Date() }, trustConfig: TrustConfiguration, cache: StatusListTokenCache? = nil, owner: StatusListOwner? = nil, networkingService: (any NetworkingServiceType)? = nil) {
		self.statusList = statusList
		self.owner = owner
		self.trustConfig = trustConfig
		self.dateProvider = dateProvider
		self.cache = cache
		self.networkingService = networkingService ?? NetworkingService()
	}

	/// Uses a fixed validation time, for callers that explicitly supply a date.
	public init(statusList: StatusList, date: Date, trustConfig: TrustConfiguration, owner: StatusListOwner? = nil, networkingService: (any NetworkingServiceType)? = nil) {
		self.init(statusList: statusList, dateProvider: { date }, trustConfig: trustConfig, owner: owner, networkingService: networkingService)
	}

	public func getStatus() async throws -> CredentialStatus {
		try await getStatus(networkingService: networkingService)
	}

	func getStatus(networkingService: any NetworkingServiceType) async throws -> CredentialStatus {
		guard let statusReference: StatusReference = .init(idx: statusList.idx, uriString: statusList.uri) else {
			throw WalletError(description: "Invalid status identifier", code: .invalidStatusToken)
		}
		let getStatus = GetStatus()
		let verifier = StatusListTokenSignatureVerifier(trustConfig: trustConfig, owner: owner)
		let tokenFetcher = StatusListTokenFetcher(
			networkingService: networkingService,
			verifier: verifier,
			dateProvider: dateProvider
		)
		let statusOwner = owner
		let trustScope = trustConfig.statusCacheScope
		let fetchClaims: FetchClaimsHandler = if let cache {
			{ format, url, clockSkew in await cache.claims(format: format, url: url, clockSkew: clockSkew, owner: statusOwner, trustScope: trustScope, fetch: tokenFetcher.getStatusClaims) }
		} else {
			tokenFetcher.getStatusClaims
		}
		let result = await getStatus.getStatus(index: statusReference.idx, url: statusReference.uri, fetchClaims: fetchClaims, clockSkew: trustConfig.clockSkew)
		switch result {
			case .success(let status): return status
			case .failure(let error):
				// Statium converts verifier errors into strings. Recover the original failure
				// from this check's verifier so authentication failures remain enforceable.
				if let verificationError = await verifier.verificationError {
					throw WalletError(description: "Status token verification failed", code: .trustError, innerError: verificationError)
				}
				throw WalletError(description: "Status check failed", code: .statusCheckFailed, innerError: error)
		}
	}
}

actor StatusListTokenSignatureVerifier: VerifyStatusListTokenSignature {
	let owner: StatusListOwner?
	let trustConfig: TrustConfiguration
	private(set) var verificationError: (any Error)?

	init(trustConfig: TrustConfiguration, owner: StatusListOwner? = nil) {
		self.owner = owner
		self.trustConfig = trustConfig
	}

	private static let logger = Logger(label: "StatusListTokenSignatureVerifier")

	func verify(statusListToken: Data, format: StatusListTokenFormat, at: Date) async throws {
		verificationError = nil
		do {
			try await verifyToken(statusListToken: statusListToken, format: format, at: at)
		} catch {
			verificationError = error
			throw error
		}
	}

	private func verifyToken(statusListToken: Data, format: StatusListTokenFormat, at: Date) async throws {
		let attTF: AttestToken.Format = switch format { case .jwt: .jwt; case .cwt: .cwt }
		let att = try x5cVerifyJwtOrCwt.parse(attestData: statusListToken, format: attTF)
		if case let .jwt(jws) = att {
			// Certificate-chain warnings must never permit an unsigned or MAC-authenticated JWT.
			guard let algorithm = jws.protectedHeader.algorithm else {
				throw WalletError(description: "Status JWT is missing a signature algorithm", code: .unsupportedAlgorithm)
			}
			switch algorithm {
			case .RS256, .RS384, .RS512,
				 .ES256, .ES384, .ES512, .ES256K,
				 .PS256, .PS384, .PS512, .EdDSA:
				break
			case .HS256, .HS384, .HS512, .none, .invalid:
				throw WalletError(description: "Unsupported status JWT signature algorithm: \(algorithm.rawValue)", code: .unsupportedAlgorithm)
			}
		}
		let (isValid, reason) = try await x5cVerifyJwtOrCwt.validateTrust(att, trustValidator: trustConfig.statusTrustManager(for: owner))
		guard isValid else {
			let message = "\(format) status token trust error: \(reason ?? "")"
			switch trustConfig.statusTrustPolicy {
			case .warning: Self.logger.warning("\(format) status token trust error", metadata: ["reason": "\(reason ?? "", sensitivity: .sensitive)"]); return
			case .enforce: throw WalletError(description: message, code: .trustError)
			}
		}
	}
}



