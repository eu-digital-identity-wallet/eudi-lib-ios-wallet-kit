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
/// Wallet error
public struct WalletError: LocalizedError {
	/// Structured error code for programmatic handling
	public enum Code: String, Sendable {
		/// The verifier requested a claim that is not present in the credential
		case claimNotFound
		/// The verifier requested a credential/document type that is not in the wallet
		case credentialNotFound
		/// The verifier requested a claim whose value does not match
		case claimValueMismatch
		/// No claim_set option could be satisfied
		case claimSetNotSatisfied
		/// A required credential_set cannot be satisfied
		case credentialSetNotSatisfied
		/// The DCQL query could not be satisfied (general)
		case dcqlQueryNotSatisfied
		/// Bluetooth is not authorized by the user
		case bleNotAuthorized
		/// Bluetooth is not supported on this device
		case bleNotSupported
		/// No documents available for presentation
		case noDocumentsAvailable
		/// The issuer is not registered
		case issuerNotRegistered
		/// trust error
		case trustError
		/// Issuer certificate trust could not be evaluated against the configured trust sources.
		case trustEvaluationUnavailable
		/// invalid status token
		case invalidStatusToken
		/// status check failed
		case statusCheckFailed
		/// Credential offer could not be resolved
		case offerResolutionFailed
		/// Issuer metadata could not be resolved
		case issuerMetadataResolutionFailed
		/// Authorization request failed (e.g. web login, PAR)
		case authorizationFailed
		/// User cancelled the login/authorization flow
		case userCancelledLogin
		/// Credential issuance request failed
		case issuanceRequestFailed
		/// OpenID4VP transaction data is invalid or cannot be authorized.
		case invalidTransactionData = "invalid_transaction_data"
		case invalidScope = "invalid_scope"
		case invalidRequest = "invalid_request"
		case invalidClient = "invalid_client"
		case accessDenied = "access_denied"
		case vpFormatsNotSupported = "vp_formats_not_supported"
		case invalidRequestUriMethod = "invalid_request_uri_method"
		case walletUnavailable = "wallet_unavailable"
		/// The DCQL/VP query resolution was invalid
		case invalidQueryResolution
		/// OpenID4VP not secured request
		case notSecuredRequest
		/// Response encryption specification missing for directPostJWT
		case responseEncryptionMissing
		/// Invalid service name or parameters
		case invalidServiceName
		/// File system access error (e.g. log file, downloads directory)
		case fileAccessError
		/// Unsupported cryptographic algorithm or key type
		case unsupportedAlgorithm
		/// Storage operation failed
		case storageError
		/// Missing VCI configuration
		case missingVciConfiguration
		/// Unsupportted credential configuration
		case unsupportedCredentialConfiguration
		/// The issuer's credential configuration no longer carries the document's format and type, so the document was
		/// not reissued and was kept. `context` names the configuration and the document on either side of the check.
		case reissuanceConfigurationMismatch
		/// no client attestation algorithm found
		case noClientAttestationAlgorithmFound
		/// invalid Wrprc
		case invalidWrprc
		/// A selected document has no usable credential and must be renewed before it is presented
		case documentNeedsRenewal
		// internal error
		case internalError
	}

	public let description: String
	/// Deprecated: prefer using `code` for programmatic error handling
	public let localizationKey: String?
	/// Structured error code for programmatic handling
	public let code: Code
	/// Additional context about the error (e.g. claim path, docType).
	public let context: [String: String]
	/// The original error that caused this wallet error, preserved for programmatic inspection.
	public let innerError: Error?

	public init(description: String, localizationKey: String? = nil, code: Code, context: [String: String] = [:], innerError: Error? = nil) {
		self.description = description
		self.localizationKey = localizationKey
		self.code = code
		self.context = context
		self.innerError = innerError
	}

	public var errorDescription: String? {
		if let localizationKey = localizationKey {
			return NSLocalizedString(localizationKey, comment: description)
		} else {
			return description
		}
	}

}
