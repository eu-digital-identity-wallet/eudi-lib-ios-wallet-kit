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
import MdocSecurity18013
import X509
import struct MdocDataModel18013.StatusList
import enum StatiumSwift.CredentialStatus
import protocol StatiumSwift.NetworkingServiceType
import Logging
import SensitivityAttribute

typealias WrprcStatusCheck = @Sendable (StatusList, TrustConfiguration) async throws -> CredentialStatus

/// Fetches the WRPRC status list with the supplied networking service or Statium's default.
func makeWrprcStatusCheck(networkingService: (any NetworkingServiceType)? = nil) -> WrprcStatusCheck {
	{ statusList, trustConfig in
		try await DocumentStatusService(statusList: statusList, trustConfig: trustConfig, owner: .registrationCertificate, networkingService: networkingService).getStatus()
	}
}

/// Token decoding and validation for both issuance and presentation.
enum WrpRegistrationCertificateValidator {
	private static let logger = Logger(label: "WrpRegistrationValidator")

	#if openid4vci
	/// Decode the WRPRC token payload into a ``WrpRegistrationPolicy`` without performing any validation.
	/// Used to preserve the decoded identity even when subsequent validation fails.
	static func decodeWrprc(_ wrprcData: Data) throws -> WrpRegistrationPolicy {
		let wrprcToken = try x5cVerifyJwtOrCwt.parse(attestData: wrprcData, format: nil)
		let wrprcPayload: Data
		switch wrprcToken {
		case .cwt(let readerAuth):
			let jsonData: Data? = if let ps = readerAuth.coseSign1.payload.asString(), let jd = ps.data(using: .ascii) { jd } else if let bs = readerAuth.coseSign1.payload.asBytes() { Data(bs) } else { nil }
			guard let jsonData else {
				throw WalletError(description: "WRPRC cwt payload cannot be decoded", code: .invalidWrprc)
			}
			wrprcPayload = jsonData
		case .jwt(let jws):
			wrprcPayload = jws.payload
		}
		return try JSONDecoder().decode(WrpRegistrationPolicy.self, from: wrprcPayload)
	}

	#endif

	/// Core WRPRC token validation shared by proximity presentation and the OpenID flows.
	/// Parses the token, checks its type header, decodes the registration policy, and validates
	/// expiration, access-certificate binding, status and trust chain.
	/// - Returns: The decoded registration policy, together with typed violations for all issues found.
	static func validateWrprcCore(_ trustConfig: TrustConfiguration, wrpac: Certificate?, wrprcData: Data, statusCheck: WrprcStatusCheck = makeWrprcStatusCheck()) async throws -> (WrpRegistrationPolicy, [RegistrationPolicyViolation]) {
		var warnings = [RegistrationPolicyViolation]()
		let wrprcToken = try x5cVerifyJwtOrCwt.parse(attestData: wrprcData, format: nil)
		let wrprcPayload: Data
		switch wrprcToken {
		case .cwt(let readerAuth):
			let type = readerAuth.coseSign1.protectedHeader.type ?? readerAuth.coseSign1.unprotectedHeader?.type
			guard let type, type == WRPRC_CWT_TYPE else {
				warnings.append(RegistrationPolicyViolation(reason: .invalidType, message: "WRPRC header type must be \(WRPRC_CWT_TYPE), got: \(type ?? "nil")"))
				let policy = try JSONDecoder().decode(WrpRegistrationPolicy.self, from: wrprcData)
				return (policy, warnings)
			}
			let jsonData: Data? = if let ps = readerAuth.coseSign1.payload.asString(), let jd = ps.data(using: .ascii) { jd } else if let bs = readerAuth.coseSign1.payload.asBytes() { Data(bs) } else { nil }
			guard let jsonData else {
				throw WalletError(description: "WRPRC cwt payload cannot be decoded", code: .invalidWrprc)
			}
			wrprcPayload = jsonData
		case .jwt(let jws):
			let type = jws.protectedHeader.type
			guard let type, type == WRPRC_JWT_TYPE else {
				warnings.append(RegistrationPolicyViolation(reason: .invalidType, message: "WRPRC header type must be \(WRPRC_JWT_TYPE), got: \(jws.protectedHeader.type ?? "nil")"))
				let policy = try JSONDecoder().decode(WrpRegistrationPolicy.self, from: jws.payload)
				return (policy, warnings)
			}
			wrprcPayload = jws.payload
		}
		let wrpIssuerPolicy = try JSONDecoder().decode(WrpRegistrationPolicy.self, from: wrprcPayload)
		if let exp = wrpIssuerPolicy.exp, Date.now > Date(timeIntervalSince1970: Double(exp)) {
			warnings.append(RegistrationPolicyViolation(reason: .expired, message: "WRPRC is expired"))
		}
		if let wrpac {
			if !wrpIssuerPolicy.isBound(to: wrpac) { warnings.append(RegistrationPolicyViolation(reason: .notBoundToAccessCertificate, message: "WRPRC not bound to requester access certificate")) }
		} else {
			warnings.append(RegistrationPolicyViolation(reason: .accessCertificateUnavailable, message: "Requester access certificate not available to check WRPRC binding"))
		}
		if let status = wrpIssuerPolicy.status {
			do {
				let credStatus = try await statusCheck(status.statusList, trustConfig)
				switch credStatus {
				case .valid: break
				case .invalid:
					warnings.append(RegistrationPolicyViolation(reason: .statusRevoked, message: "WRPRC status: revoked"))
				case .suspended:
					warnings.append(RegistrationPolicyViolation(reason: .statusSuspended, message: "WRPRC status: suspended"))
				case .applicationSpecific(let code):
					warnings.append(RegistrationPolicyViolation(reason: .statusApplicationSpecific, message: "WRPRC status: application-specific (\(code))"))
				case .reserved(let code):
					warnings.append(RegistrationPolicyViolation(reason: .statusApplicationSpecific, message: "WRPRC status: reserved (\(code))"))
				}
			} catch let error as WalletError where error.code == .trustError {
				warnings.append(RegistrationPolicyViolation(reason: .statusTrustError, message: "WRPRC status-list token could not be authenticated: \(error.localizedDescription)"))
			} catch {
				Self.logger.warning("WRPRC status list could not be retrieved")
				warnings.append(RegistrationPolicyViolation(reason: .statusRetrievalFailed, message: "WRPRC status list could not be retrieved"))
			}
		} else {
			warnings.append(RegistrationPolicyViolation(reason: .statusMissing, message: "WRPRC does not have status list"))
		}
		#if canImport(EudiEtsi1196x2)
		let (isValid, reason) = try await x5cVerifyJwtOrCwt.validateTrust(wrprcToken, trustValidator: trustConfig.registrationTrustManager)
		if !isValid {
			let message = "\(wrprcToken.format.rawValue) trust error: \(reason ?? "")"
			Self.logger.warning("Registration certificate trust error", metadata: ["reason": "\(reason ?? "", sensitivity: .sensitive)"])
			warnings.append(RegistrationPolicyViolation(reason: .trustError, message: message))
		}
		#endif
		return (wrpIssuerPolicy, warnings)
	}
}
