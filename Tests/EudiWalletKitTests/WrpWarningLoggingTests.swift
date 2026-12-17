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

import SensitivityAttribute
import Testing
@testable import EudiWalletKit

@Test func wrpWarningMetadataPublishesCodesAndKeepsDetailsPrivate() {
	let warnings = ["query-id": [
		PresentationPolicyViolation(reason: .overAskedClaims(docType: "private-document-type", claims: nil), message: "private claim path"),
		PresentationPolicyViolation(reason: .statusRevoked, message: "Registration certificate was revoked")
	]]
	let metadata = wrpWarningMetadata(warnings, code: { $0.reason.logCode }, details: String(describing: warnings))

	#expect(metadata["warning.codes"]?.description == "overAskedClaims, statusRevoked")
	#expect(metadata["warning.codes"]?.attributes[Sensitivity.self] == .public)
	#expect(metadata["warnings"]?.description.contains("private claim path") == true)
	#expect(metadata["warnings"]?.attributes[Sensitivity.self] == .sensitive)
	#expect(RegistrationFailureReason.credentialNotCovered(credentialId: "private-configuration").logCode == "credentialNotCovered")
}
