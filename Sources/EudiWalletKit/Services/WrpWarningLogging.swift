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

import Logging
import SensitivityAttribute

func wrpWarningMetadata<Warning>(
	_ warnings: [String: [Warning]], code: (Warning) -> String, details: @autoclosure () -> String
) -> Logger.Metadata {
	let codes = Set(warnings.values.joined().map(code)).sorted()
	return [
		"warning.codes": "\(codes.isEmpty ? "other" : codes.joined(separator: ", "), sensitivity: .public)",
		"warnings": "\(details(), sensitivity: .sensitive)"
	]
}

extension RegistrationFailureReason {
	var logCode: String {
		switch self {
		case .credentialNotCovered: "credentialNotCovered"
		case .entitlementMissing: "entitlementMissing"
		case .expired, .statusRevoked, .statusSuspended, .statusApplicationSpecific,
			.statusMissing, .statusRetrievalFailed, .statusTrustError, .trustError, .invalidType,
			.payloadDecodingFailed, .invalidCertificate, .wrpacDecodingFailed,
			.notBoundToAccessCertificate, .accessCertificateUnavailable, .other:
			String(describing: self)
		}
	}
}

extension PresentationFailureReason {
	var logCode: String {
		switch self {
		case .overAskedClaims: "overAskedClaims"
		case .entitlementMissing: "entitlementMissing"
		case .expired, .statusRevoked, .statusSuspended, .statusApplicationSpecific, .statusMissing,
			.statusRetrievalFailed, .statusTrustError, .trustError, .invalidType, .payloadDecodingFailed,
			.invalidCertificate, .wrpacDecodingFailed, .notBoundToAccessCertificate,
			.accessCertificateUnavailable, .wrprcNotRepeated, .wrprcMismatch, .wrprcMissing, .other:
			String(describing: self)
		}
	}
}
