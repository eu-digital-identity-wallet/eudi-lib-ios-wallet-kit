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
import MdocDataModel18013
import OpenID4VCI
import WalletStorage

struct CredentialConfiguration: Codable, Sendable {
	/// the credential issuer identifier (issuer URL)
	let configurationIdentifier: CredentialConfigurationIdentifier
	let credentialIssuerIdentifier: String
    let docType: String?
	let vct: String?
    let scope: String?
	let supportsAttestationProofType: Bool
	let supportsJwtProofTypeWithAttestation: Bool
	let supportsPlainJwtProof: Bool
	/// Kept separately for same-key JWT fallback; absent in older persisted configurations.
	let jwtProofSigningAlgValuesSupported: [String]?
    let credentialSigningAlgValuesSupported: [String]
	let dpopSigningAlgValuesSupported: [String]?
	let clientAttestationPopSigningAlgValuesSupported: [String]?
	let issuerDisplay: [DisplayMetadata]    
    let display: [DisplayMetadata]
    let claims: [Claim]
    let credentialMetadata: ConfigurationCredentialMetadata?
   	let format: DocDataFormat
	let defaultCredentialOptions: CredentialOptions

	init(
		configurationIdentifier: CredentialConfigurationIdentifier,
		credentialIssuerIdentifier: String,
		docType: String? = nil,
		vct: String? = nil,
		scope: String? = nil,
		supportsAttestationProofType: Bool,
		supportsJwtProofTypeWithAttestation: Bool,
		supportsPlainJwtProof: Bool,
		credentialSigningAlgValuesSupported: [String],
		jwtProofSigningAlgValuesSupported: [String]? = nil,
		dpopSigningAlgValuesSupported: [String]?,
		clientAttestationPopSigningAlgValuesSupported: [String]?,
		issuerDisplay: [DisplayMetadata],
		display: [DisplayMetadata],
		claims: [Claim],
		credentialMetadata: ConfigurationCredentialMetadata? = nil,
		format: DocDataFormat,
		defaultCredentialOptions: CredentialOptions
	) {
		self.configurationIdentifier = configurationIdentifier
		self.credentialIssuerIdentifier = credentialIssuerIdentifier
		self.docType = docType
		self.vct = vct
		self.scope = scope
		self.supportsAttestationProofType = supportsAttestationProofType
		self.supportsJwtProofTypeWithAttestation = supportsJwtProofTypeWithAttestation
		self.supportsPlainJwtProof = supportsPlainJwtProof
		self.jwtProofSigningAlgValuesSupported = jwtProofSigningAlgValuesSupported
		self.credentialSigningAlgValuesSupported = credentialSigningAlgValuesSupported
		self.dpopSigningAlgValuesSupported = dpopSigningAlgValuesSupported
		self.clientAttestationPopSigningAlgValuesSupported = clientAttestationPopSigningAlgValuesSupported
		self.issuerDisplay = issuerDisplay
		self.display = display
		self.claims = claims
		self.credentialMetadata = credentialMetadata
		self.format = format
		self.defaultCredentialOptions = defaultCredentialOptions
	}
 }

struct DeferredIssuanceModel: Codable, Sendable {
	let deferredCredentialEndpoint: CredentialIssuerEndpoint
	let transactionId: TransactionId
	let publicKeys: [Data]
	let derKeyData: Data?
	let timeStamp: TimeInterval
	/// Seconds the issuer asks the wallet to wait before the next deferred credential request.
	let interval: TimeInterval?
	/// The key that signs the DPoP proofs of the transaction. If nil, the per-issuer DPoP key signs them.
	let dpopKeyId: String?
}

public extension WalletStorage.Document {
	/// Seconds the issuer asks the wallet to wait before the next deferred credential request.
	/// Nil when the document is not deferred or the issuer sent no interval.
	var deferredIssuanceInterval: TimeInterval? {
		guard status == .deferred else { return nil }
		return (try? JSONDecoder().decode(DeferredIssuanceModel.self, from: data))?.interval
	}
}

struct PendingIssuanceModel: Codable {
	// pending reason
	enum PendingReason: Codable {
		case presentation_request_url(String)
	}
	let pendingReason: PendingReason
	let configuration: CredentialConfiguration
	let metadataKey: String
	let pckeCodeVerifier: String
	let pckeCodeVerifierMethod: String
	let state: String
}

enum IssuanceOutcome {
	case issued([(data: Data, publicKey: Data)], CredentialConfiguration, AuthorizedRequest, notificationId: String?)
	case deferred(DeferredIssuanceModel, CredentialConfiguration, AuthorizedRequest)
	case pending(PendingIssuanceModel)
}

extension IssuanceOutcome {
	var isDeferred: Bool {
		switch self {
		case .deferred(_, _, _): true
		default: false
		}
	}
	var isPending: Bool {
		switch self {
		case .pending(_): true
		default: false
		}
	}
	var pendingOrDeferredStatus: DocumentStatus? {
		switch self {
		case .deferred(_, _, _): .deferred
		case .pending(_): .pending
		default: nil
		}
	}

	func getDataToSave(index: Int, format: DocDataFormat) -> Data {
		guard case let .issued(dataPairs, _, _, _) = self, dataPairs.count > index else { return Data() }
		let (data, _) = dataPairs[index]
		return data
	}

	func getPublicKey(index: Int) -> Data {
		guard case let .issued(dataPairs, _, _, _) = self, dataPairs.count > index else { return Data() }
		let (_, pk) = dataPairs[index]
		return pk
	}
}
#endif
