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
import OrderedCollections
import X509
#if openid4vp
import OpenID4VP
#endif

/// Validates the WRP registration certificate (WRPRC) of a verifier (relying party) during presentation.
public actor WrpVpRegistrationValidator {
	private let statusCheck: WrprcStatusCheck
	/// Trust configuration used to validate the reader/relying-party registration certificate.
	public let trustConfig: TrustConfiguration
	public let date: Date?
	#if openid4vp
	public var dcqlQueryable: DefaultDcqlQueryable?
	#endif

	static let logger = Logger(label: "WrpRegistrationValidator")
	/// Label of the `ItemsRequest.requestInfo` member carrying the WRPRC in ISO/IEC 18013-5 requests (ETSI TS 119 472-2)
	static let REG_CERT_REQUEST_INFO_KEY = "euWrprc"
	static let serviceProviderEntitlement = "https://uri.etsi.org/19475/Entitlement/Service_Provider"
	/// The registration policy decoded from the WRPRC by the last `validateCertificate` call, if any.
	public var wrpVpRegistrationPolicy: WrpRegistrationPolicy?
	/// Typed violations collected during validation, keyed by credential query identifier; the empty key holds request-wide violations.
	public var wrpVpWarnings = [String:[PresentationPolicyViolation]]()

	#if openid4vp
	/// - Parameter statusNetworking: Networking for the WRPRC status list request. Defaults to Statium's `NetworkingService()`.
	public init(date: Date = .now, trustConfig: TrustConfiguration, dcqlQueryable: DefaultDcqlQueryable? = nil, statusNetworking: (any NetworkingServiceType)? = nil) {
		self.trustConfig = trustConfig
		self.date = date
		self.dcqlQueryable = dcqlQueryable
		self.statusCheck = makeWrprcStatusCheck(networkingService: statusNetworking)
	}

	init(trustConfig: TrustConfiguration, dcqlQueryable: DefaultDcqlQueryable, statusCheck: @escaping WrprcStatusCheck) {
		self.trustConfig = trustConfig
		self.date = .now
		self.dcqlQueryable = dcqlQueryable
		self.statusCheck = statusCheck
	}
	
	public func set(dcqlQueryable: DefaultDcqlQueryable?) { self.dcqlQueryable = dcqlQueryable }

	#else
	public init(date: Date = .now, trustConfig: TrustConfiguration, statusNetworking: (any NetworkingServiceType)? = nil) {
		self.trustConfig = trustConfig
		self.date = date
		self.statusCheck = makeWrprcStatusCheck(networkingService: statusNetworking)
	}
	#endif

	/// Resets state from the previous request so it does not leak into the next one.
	public func resetValidations() {
		wrpVpRegistrationPolicy = nil
		wrpVpWarnings = [:]
	}

	#if openid4vp
	/// The outcome for a request that has no WRPRC. The warning policy adds a warning. The enforce policy rejects the request.
	public func missingCertificate() async -> Authorization {
		resetValidations()
		let message = "verifier_info has no WRPRC"
		wrpVpWarnings["", default: []].append(PresentationPolicyViolation(reason: .wrprcMissing, message: message))
		return trustConfig.wrprcVpTrustPolicy == .enforce ?
			.notGranted(error: .init(message)) :
			.granted(warnings: ["": [.init(message)]])
	}

	public func validateCertificate(wrpac: Certificate, wrprc: String, dcql: DCQL) async -> Authorization {
		resetValidations()
		guard let wrprcData = SerializedRegistrationCertificate.decode(wrprc) else {
			wrpVpWarnings["", default: []].append(PresentationPolicyViolation(reason: .invalidCertificate, message: "WRPRC cannot be decoded"))
			let policyViolationWarnings = wrpVpWarnings.mapValues { $0.map { PolicyViolation($0.message) } }
			return trustConfig.wrprcVpTrustPolicy == .enforce ?
				.notGranted(error: .init("WRPRC cannot be decoded")) :
				.granted(warnings: policyViolationWarnings)
		}
		return await validateCertificate(wrpac: wrpac, wrprcData: wrprcData, dcql: dcql)
	}

	/// Validate the relying party registration certificate (WRPRC) carried in an ISO/IEC 18013-5 device request.
	///
	/// According to ETSI TS 119 472-2 (proximity profile), the WRPRC is repeated in the `requestInfo`
	/// member of each `ItemsRequest`, under the "euWrprc" label, as a CBOR byte string containing
	/// the serialization of the registration certificate (JWT or CWT).
	/// - Parameters:
	///   - wrpac: The relying party access certificate (reader authentication leaf certificate), if available
	///   - deviceRequest: The decoded device request received from the verifier
	///   - dcql: A DCQL query equivalent to the requested items, used to validate the request scope against the registration policy
	/// - Returns: The authorization result, or `nil` when the request carries no registration certificate
	public func validateDeviceRequestCertificate(wrpac: Certificate?, deviceRequest: DeviceRequest, dcql: DCQL) async -> Authorization? {
		guard let wrprcData = registrationCertificate(in: deviceRequest) else { return nil }
		return await validateCertificate(wrpac: wrpac, wrprcData: wrprcData, dcql: dcql)
	}

	/// Validate the relying party registration certificate and check the requested items against the registration policy.
	/// - Parameters:
	///   - wrpac: The relying party access certificate (reader authentication leaf certificate), if available
	///   - wrprcData: The raw WRPRC token bytes (JWT or CWT serialization)
	///   - dcql: A DCQL query equivalent to the requested items, used to validate the request scope against the registration policy
	/// - Returns: The authorization result; warnings are keyed by credential query identifier,
	///   with the empty key used for request-wide warnings
	public func validateCertificate(wrpac: Certificate?, wrprcData: Data, dcql: DCQL) async -> Authorization {
		do {
			let failure = try await validateRegistration(wrpac: wrpac, wrprcData: wrprcData) { policy in
				guard let dcqlQueryable else { throw WalletError(description: "DCQL queryable not computed", code: .internalError) }
				do {
					let options = try OpenId4VpUtils.resolveDcql(dcql, queryable: dcqlQueryable)
					OpenId4VpUtils.validateDcqlPolicy(credentialSetOptions: options, policy: policy, sdJwtDocuments: dcqlQueryable.sdJwtDocuments, wrpVpWarnings: &wrpVpWarnings)
				} catch {
					// A query the wallet cannot satisfy is not a registration failure; the presentation service reports it.
					wrpVpWarnings["", default: []].append(PresentationPolicyViolation(reason: .other, message: "Request scope could not be checked: \(error.localizedDescription)"))
				}
			}
			if let failure { return .notGranted(error: PolicyViolation(failure)) }
			return .granted(warnings: wrpVpWarnings.mapValues { $0.map { PolicyViolation($0.message) } })
		} catch {
			return trustConfig.wrprcVpTrustPolicy == .enforce ?
				.notGranted(error: .init(error.localizedDescription)) :
				.granted(warnings: ["": [.init(error.localizedDescription)]])
		}
	}
	#else
	/// Validates a proximity request using native mdoc items when OpenID4VP is disabled.
	func validateDeviceRequestCertificate(wrpac: Certificate?, deviceRequest: DeviceRequest, itemsRequested: RequestItems, documents: [IssuerSigned]) async throws -> Bool {
		guard let wrprcData = registrationCertificate(in: deviceRequest) else { return false }
		let failure: String?
		do {
			failure = try await validateRegistration(wrpac: wrpac, wrprcData: wrprcData) { policy in
				try validateMdocScope(itemsRequested, documents: documents, policy: policy)
			}
		} catch {
			failure = trustConfig.wrprcVpTrustPolicy == .enforce ? error.localizedDescription : nil
		}
		if let failure {
			throw WalletError(description: "WRP registration certificate validation failed: \(failure)", code: .invalidWrprc)
		}
		return true
	}

	private func validateMdocScope(_ itemsRequested: RequestItems, documents: [IssuerSigned], policy: WrpRegistrationPolicy) throws {
		var selectionOptions = [[String]]()
		var violations = [PresentationPolicyViolation]()
		for (queryIndex, (docType, namespaces)) in itemsRequested.enumerated() {
			let queryID = "cred\(queryIndex)"
			let candidates = documents.filter { $0.issuerAuth.mso.docType == docType }
			let options: [String] = candidates.enumerated().compactMap { index, document in
				let satisfiesRequest = namespaces.allSatisfy { namespace, items in
					let issued = Set(document.issuerNameSpaces?[namespace]?.map(\.elementIdentifier) ?? [])
					return items.allSatisfy { issued.contains($0.elementIdentifier) }
				}
				return satisfiesRequest ? "\(queryID)-\(index)" : nil
			}
			guard !options.isEmpty else {
				throw WalletError(description: "Credential of type \(docType) cannot satisfy the requested claims", code: .credentialNotFound)
			}
			selectionOptions.append(options)
			guard let credential = policy.credentials?.first(where: { $0.meta.doctypeValue == docType }) else {
				violations.append(PresentationPolicyViolation(reason: .overAskedClaims(docType: docType, claims: nil), message: "Credential '\(docType)' (query: \(queryID)) is not declared in the registration certificate policy"))
				continue
			}
			guard let permittedClaims = credential.claims else { continue }
			let requestedPaths = namespaces.flatMap { namespace, items in
				items.map { ClaimPath([.claim(name: namespace), .claim(name: $0.elementIdentifier)]) }
			}
			let extraPaths = requestedPaths.filter { path in
				!permittedClaims.contains { claim in
					let permitted = claim.path.value
					return permitted.count <= path.value.count && zip(permitted, path.value).allSatisfy { $0.0.contains($0.1) }
				}
			}
			if !extraPaths.isEmpty {
				let fields = extraPaths.map { $0.value.map(\.description).joined(separator: "/") }.joined(separator: ", ")
				violations.append(PresentationPolicyViolation(reason: .overAskedClaims(docType: docType, claims: extraPaths), message: "Credential '\(docType)' requests claims beyond policy scope. Extra fields: [\(fields)]"))
			}
		}
		guard !violations.isEmpty else { return }
		// Match the credential-selection keys used by the DCQL path for BLE requests.
		let selections = selectionOptions.reduce([[]]) { partialSelections, options in
			partialSelections.flatMap { selection in options.map { selection + [$0] } }
		}
		for selection in selections {
			wrpVpWarnings[selection.joined(separator: "|")] = violations
		}
	}
	#endif

	private func registrationCertificate(in deviceRequest: DeviceRequest) -> Data? {
		resetValidations()
		var wrprcValues = [Data]()
		for docR in deviceRequest.docRequests {
			guard let extValue = docR.itemsRequest.requestInfo?.extensions?[Self.REG_CERT_REQUEST_INFO_KEY],
				case let .byteString(bs) = extValue else { continue }
			wrprcValues.append(Data(bs))
		}
		guard let wrprcData = wrprcValues.first else { return nil }
		if wrprcValues.count < deviceRequest.docRequests.count { wrpVpWarnings["", default: []].append(PresentationPolicyViolation(reason: .wrprcNotRepeated, message: "WRPRC not repeated in every ItemsRequest.requestInfo")) }
		if wrprcValues.dropFirst().contains(where: { $0 != wrprcData }) { wrpVpWarnings["", default: []].append(PresentationPolicyViolation(reason: .wrprcMismatch, message: "Different WRPRC values found in ItemsRequest.requestInfo")) }
		return wrprcData
	}

	/// Returns the failure message when the active trust policy rejects the request.
	private func validateRegistration(wrpac: Certificate?, wrprcData: Data, validateScope: (WrpRegistrationPolicy) throws -> Void) async throws -> String? {
		do {
			let (policy, warnings) = try await WrpRegistrationCertificateValidator.validateWrprcCore(trustConfig, wrpac: wrpac, wrprcData: wrprcData, statusCheck: statusCheck)
			wrpVpRegistrationPolicy = policy
			wrpVpWarnings[""] = warnings.map { PresentationPolicyViolation(from: $0) }
			let enforceableReasons: Set<PresentationFailureReason> = [.expired, .statusRevoked, .statusSuspended, .statusApplicationSpecific, .statusMissing, .statusTrustError, .trustError, .invalidType]
			if trustConfig.wrprcVpTrustPolicy == .enforce,
			   let enforceable = wrpVpWarnings[""]?.first(where: { enforceableReasons.contains($0.reason) }) {
				return enforceable.message
			}
			Self.validateEntitlements(policy: policy, expectedEntitlement: Self.serviceProviderEntitlement, wrpVpWarnings: &wrpVpWarnings)
			try validateScope(policy)
			return nil
		} catch {
			wrpVpWarnings["", default: []].append(PresentationPolicyViolation(reason: .other, message: "WRP policy could not be created: \(error.localizedDescription)"))
			Self.logger.error("Error validating registration certificate", metadata: ["error": "\(String(describing: error), sensitivity: .sensitive)"])
			throw error
		}
	}

	/// Warn when the WRPRC `entitlements` claim is present but does not include the expected operation.
	static func validateEntitlements(policy: WrpRegistrationPolicy, expectedEntitlement: String, wrpVpWarnings: inout [String: [PresentationPolicyViolation]]) {
		guard let entitlements = policy.entitlements else { return }
		if !entitlements.contains(expectedEntitlement) {
			wrpVpWarnings["", default: []].append(PresentationPolicyViolation(reason: .entitlementMissing(expected: expectedEntitlement), message: "Registration certificate entitlements \(entitlements) do not include '\(expectedEntitlement)'"))
		}
	}
}
