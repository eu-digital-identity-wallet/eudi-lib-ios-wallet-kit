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
