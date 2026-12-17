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
import MdocSecurity18013
import X509
import protocol StatiumSwift.NetworkingServiceType
import OpenID4VCI
import Logging
import SensitivityAttribute
import struct OpenID4VCI.PolicyViolation

/// Validates the WRP registration certificate (WRPRC) of a credential issuer during OpenID4VCI issuance.
public actor WrpVciRegistrationValidator {
	static func decodeWrprc(_ wrprcData: Data) throws -> WrpRegistrationPolicy {
		try WrpRegistrationCertificateValidator.decodeWrprc(wrprcData)
	}

	static func validateWrprcCore(_ trustConfig: TrustConfiguration, wrpac: Certificate?, wrprcData: Data, statusCheck: WrprcStatusCheck = makeWrprcStatusCheck()) async throws -> (WrpRegistrationPolicy, [RegistrationPolicyViolation]) {
		try await WrpRegistrationCertificateValidator.validateWrprcCore(trustConfig, wrpac: wrpac, wrprcData: wrprcData, statusCheck: statusCheck)
	}

	private let statusCheck: WrprcStatusCheck
	/// Trust configuration used to validate the issuer registration certificate.
	public let trustConfig: TrustConfiguration
	public let date: Date?
	static let logger = Logger(label: "WrpRegistrationValidator")
	/// The registration policy decoded from the WRPRC by the last ``validateCertificate(wrpac:wrprc:offeredConfigurations:)`` call, if any.
	/// Preserved even when validation fails (expiry, revocation, trust error) so the decoded identity can be inspected.
	public var wrpVciRegistrationPolicy: WrpRegistrationPolicy?
	/// Typed violations collected during validation, keyed by credential configuration identifier; the empty key holds request-wide violations.
	public var wrpVciWarnings = [String: [RegistrationPolicyViolation]]()

	/// - Parameter statusNetworking: Networking for the WRPRC status list request. Defaults to Statium's `NetworkingService()`.
	public init(date: Date = .now, trustConfig: TrustConfiguration, statusNetworking: (any NetworkingServiceType)? = nil) {
		self.trustConfig = trustConfig
		self.date = date
		self.statusCheck = makeWrprcStatusCheck(networkingService: statusNetworking)
	}

	init(trustConfig: TrustConfiguration, statusCheck: @escaping WrprcStatusCheck) {
		self.trustConfig = trustConfig
		self.date = .now
		self.statusCheck = statusCheck
	}
	/// Validate the WRP registration certificate (WRPRC) delivered in the issuer metadata
	/// `issuer_info` during OpenID4VCI issuance.
	///
	/// Intended to back the `OpenId4VCIConfig.registrationCertificatePolicy` closure of the
	/// OpenID4VCI library, which supplies the WRPAC and WRPRC as opaque strings.
	/// - Parameters:
	///   - wrpac: The WRP access certificate that signed the issuer metadata (base64 DER, single X.509 leaf)
	///   - wrprc: The base64url-encoded WRPRC from `issuer_info`, or a raw compact JWT for compatibility
	///   - offeredConfigurations: The credential configurations referenced by the resolved credential offer
	/// - Returns: The authorization result; warnings are keyed by credential configuration identifier,
	///   with the empty key used for request-wide warnings
	public func validateCertificate(wrpac: String, wrprc: String, offeredConfigurations: [CredentialConfigurationIdentifier: CredentialSupported]) async -> Authorization {
		do {
			let wrpacCertificate: Certificate?
			if let wrpacDer = Data(base64Encoded: wrpac), let certificate = try? Certificate(derEncoded: Array(wrpacDer)) {
				wrpacCertificate = certificate
			} else {
				wrpacCertificate = nil
				wrpVciWarnings["", default: []].append(RegistrationPolicyViolation(reason: .wrpacDecodingFailed, message: "WRPAC cannot be decoded"))
			}
			let wrprcData = SerializedRegistrationCertificate.decode(wrprc)
			guard let wrprcData else { throw WalletError(description: "WRPRC cannot be decoded", code: .invalidWrprc) }
			wrpVciRegistrationPolicy = try? Self.decodeWrprc(wrprcData)
			let (policy, warns) = try await Self.validateWrprcCore(trustConfig, wrpac: wrpacCertificate, wrprcData: wrprcData, statusCheck: statusCheck)
			wrpVciRegistrationPolicy = policy
			wrpVciWarnings[""] = warns
			var vciNotCoveredWarnings = [String: [RegistrationPolicyViolation]]()
			Self.validateOfferedConfigurations(offeredConfigurations, policy: policy, wrpVciWarnings: &vciNotCoveredWarnings)
			wrpVciWarnings.merge(vciNotCoveredWarnings, uniquingKeysWith: { (_, new) in new })
			Self.validateEntitlements(offeredConfigurations, policy: policy, isPid: { trustConfig.pidAttestationTypes.contains($0) }, wrpVciWarnings: &wrpVciWarnings)
			let policyViolationWarnings = wrpVciWarnings.mapValues { $0.map { PolicyViolation($0.message) } }
			// Under .enforce, hard failures block issuance.
			if trustConfig.wrprcVciTrustPolicy == .enforce {
				if let enforceable = wrpVciWarnings[""]?.first(where: { Self.enforceableReasons.contains($0.reason) }) {
					return .notGranted(error: PolicyViolation(enforceable.message))
				}
				let vciNotCoveredViolationWarnings = vciNotCoveredWarnings.mapValues { $0.map { PolicyViolation($0.message) } }
				if let notCoveredViolation = vciNotCoveredViolationWarnings.first?.value.first {
					return .notGranted(error: notCoveredViolation)
				}
			}
			return .granted(warnings: policyViolationWarnings)
		} catch {
			let reason: RegistrationFailureReason = .wrpacDecodingFailed
			let violation = RegistrationPolicyViolation(reason: reason, message: error.localizedDescription)
			wrpVciWarnings["", default: []].append(violation)
			Self.logger.error("Error validating registration certificate", metadata: ["error": "\(String(describing: error), sensitivity: .sensitive)"])
			let policyViolation = PolicyViolation(error.localizedDescription)
			return trustConfig.wrprcVciTrustPolicy == .enforce ?
				.notGranted(error: policyViolation) :
				.granted(warnings: ["": [policyViolation]])
		}
	}

	/// Reasons that cause `.notGranted` when `wrprcTrustPolicy == .enforce`.
	private static let enforceableReasons: Set<RegistrationFailureReason> = [
		.expired, .statusRevoked, .statusSuspended, .statusApplicationSpecific, .statusMissing, .statusTrustError, .trustError, .invalidType
	]

	/// Check each offered credential configuration against the attestations the issuer is
	/// registered to provide (`provides_attestations` claim of the WRPRC).
	/// Warnings for uncovered configurations are appended to `wrpVciWarnings`, keyed by credential configuration identifier.
	static func validateOfferedConfigurations(_ offeredConfigurations: [CredentialConfigurationIdentifier: CredentialSupported], policy: WrpRegistrationPolicy, wrpVciWarnings: inout [String: [RegistrationPolicyViolation]]) {
		let providedAttestations = policy.providesAttestations ?? []
		for (identifier, supported) in offeredConfigurations {
			let isCovered: Bool = switch supported {
			case .msoMdoc(let msoMdoc): providedAttestations.contains { $0.meta.doctypeValue == msoMdoc.docType }
			case .sdJwtVc(let sdJwtVc): providedAttestations.contains { attestation in
				if let vct = sdJwtVc.vct { attestation.meta.vctValues?.contains(vct) ?? false } else { false } }
			default: false
			}
			if !isCovered {
				wrpVciWarnings[identifier.value, default: []].append(RegistrationPolicyViolation(reason: .credentialNotCovered(credentialId: identifier.value), message: "Credential configuration \(identifier.value) is not covered by the issuer registration certificate"))
			}
		}
	}

	/// Records each unmet provider role. Non-PID offers accept any registered EAA role;
	/// mixed offers require both PID and EAA registration.
	static func validateEntitlements(
		_ offeredConfigurations: [CredentialConfigurationIdentifier: CredentialSupported],
		policy: WrpRegistrationPolicy,
		isPid: (String) -> Bool,
		wrpVciWarnings: inout [String: [RegistrationPolicyViolation]]
	) {
		let offered = offeredConfigurations.values.map { supported -> PolicyCredentialMeta in
			switch supported {
			case .msoMdoc(let mdoc): return .init(doctypeValue: mdoc.docType)
			case .sdJwtVc(let sdJwt): return .init(vctValues: sdJwt.vct.map { [$0] })
			default: return .init()
			}
		}
		let unmet = policy.findUnmetEntitlements(offered: offered, isPid: isPid)
		for requirement in EntitlementRequirement.allCases where unmet.contains(requirement) {
			let expected = requirement.acceptedEntitlements.joined(separator: " or ")
			wrpVciWarnings["", default: []].append(RegistrationPolicyViolation(
				reason: .entitlementMissing(expected: expected),
				message: "WRPRC is missing required entitlement: \(expected)"
			))
		}
	}

}

#endif
