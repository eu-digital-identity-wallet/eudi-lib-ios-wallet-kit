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

#if openid4vp
import Foundation
import Copyable
import struct OpenID4VP.PreregisteredClient
import class OpenID4VP.JWSAlgorithm
import enum OpenID4VP.WebKeySource
import struct OpenID4VP.WebKeySet
import enum OpenID4VP.ResponseEncryptionConfiguration
import struct OpenID4VP.SupportedTransactionDataType
import enum OpenID4VP.ErrorDispatchPolicy
import enum OpenID4VP.ResponseMode
import struct OpenID4VP.RegistrationCertificatePolicy

/// Client identifier scheme for verifier authentication
///
/// Defines different methods for validating and authenticating verifiers
/// during presentation flows.
public enum ClientIdScheme: Sendable {

	/// Client identifier scheme for pre-registered verifiers that are known and trusted by the wallet.
	///
	/// This scheme allows wallets to maintain a list of trusted verifiers that have been vetted
	/// and approved in advance. It provides the highest level of trust as verifiers are explicitly
	/// whitelisted with their credentials and metadata.
	///
	/// - Parameter preregisteredClients: List of pre-approved client configurations with their
	///   client IDs, legal names, and cryptographic parameters
	case preregistered([PreregisteredClient])

	/// Client identifier scheme using X.509 certificate validation with DNS Subject Alternative Names.
	///
	/// This scheme validates clients using X.509 certificates where the client identifier
	/// matches a DNS name in the certificate's Subject Alternative Name (SAN) extension.
	/// Provides strong cryptographic authentication based on PKI infrastructure.
	case x509SanDns

	/// Client identifier scheme using X.509 certificate hash validation.
	///
	/// This scheme validates verifiers by comparing the hash of their X.509 certificate
	/// against expected values. Provides certificate-based authentication with additional
	/// integrity verification through hash comparison.
	case x509Hash

	/// Client identifier scheme using redirect URI validation.
	///
	/// This scheme validates verifiers based on their registered redirect URIs.
	/// The client identifier must match or be associated with a valid redirect URI
	/// that the verifier is authorized to use.
	case redirectUri
}

/// The response mode the wallet prefers for the authorization response.
///
/// When set, the library uses this mode instead of the mode from the Verifier's request.
/// The response URI is always taken from the request regardless of this setting.
public enum PreferredResponseMode: Sendable {
	/// Send the authorization response as a direct POST.
	case directPost
	/// Send the authorization response as an encrypted direct POST JWT.
	case directPostJWT
}

/// Configuration for OpenID4VP (OpenID for Verifiable Presentations) protocol.
///
/// This structure contains the necessary configuration parameters for implementing
/// the OpenID4VP specification, which enables the presentation of verifiable credentials
/// to relying parties in a standardized way.
@Copyable
public struct OpenId4VpConfiguration: Sendable {
	/// Supported client identifier schemes for verifier authentication
	///
	/// Determines which authentication methods are accepted when validating verifiers.
	/// Multiple schemes can be configured to support different types of verifiers.
	public let clientIdSchemes: [ClientIdScheme]
	/// Configuration for encrypting the presentation response
	///
	/// When provided, the wallet will encrypt the presentation response using the specified
	/// encryption parameters before sending it to the verifier.
	public let responseEncryptionConfiguration: ResponseEncryptionConfiguration?
	/// The response mode the wallet wants the library to use for the authorization response.
	///
	/// When set, the library uses this mode (e.g. `.directPostJWT`) instead of the mode
	/// from the Verifier's request. The response URI is always taken from the request.
	/// When `nil`, the library uses the mode from the request (default behavior).
	public let preferredResponseMode: PreferredResponseMode?
	/// Configuration for supported transaction data types
	///
	/// When provided all request with transaction data will be validated against the list
	public let supportedTransactionDataTypes: [SupportedTransactionDataType]
	///If true WRP Registration Certificate (WRPRC) validationc is performed during request authorization. If nil, WRPRC validation is skipped.
	public let validateRegistrationCertificate: Bool
	/// Controls which verifiers may receive protocol-level request validation errors.
	///
	/// Defaults to `.allClients`, preserving the existing wallet configuration. This allows
	/// error responses to be sent even when verifier authentication fails. Select
	/// `.onlyAuthenticatedClients` to restrict these notifications to authenticated verifiers.
	/// Responses are only attempted when the OpenID4VP library provides dispatch details.
	public let errorDispatchPolicy: ErrorDispatchPolicy
	/// Whether the wallet requires the request object fetched with `request_uri_method=post` to be encrypted (JWE).
	///
	/// Defaults to `true`: a verifier answering with a plain signed request object (JWS) is rejected.
	/// Setting `false` lets the wallet accept a signed, unencrypted request object. The signature and the
	/// verifier certificate are validated in both modes; only the confidentiality of the request object in transit is lowered.
	///
	/// - Note: With `false`, OpenID4VP does not currently include `authorization_encryption_alg_values_supported` and
	///   `authorization_encryption_enc_values_supported` in `wallet_metadata`, even if response encryption is configured.
	public let requiresJarEncryption: Bool
	/// JWS algorithms the wallet accepts for a signed request object fetched through `request_uri`.
	///
	/// `nil` keeps the library default (ES256). An empty list is invalid: the presentation request fails with
	/// ``WalletError/Code/unsupportedAlgorithm``. The list is also advertised to the verifier in
	/// `wallet_metadata.request_object_signing_alg_values_supported`.
	///
	/// - Note: OpenID4VP does not currently apply this list to a request object passed by value (`request`).
	///   The signature of such a request is still verified.
	public let jarSigningAlgorithms: [JWSAlgorithm]?
	
	public static let defaultClientIdSchemes: [ClientIdScheme] = [.x509SanDns, .x509Hash, .redirectUri]

	public init() {
		self.clientIdSchemes = Self.defaultClientIdSchemes
		self.responseEncryptionConfiguration = nil
		self.supportedTransactionDataTypes = []
		self.preferredResponseMode = nil
		self.validateRegistrationCertificate = true
		self.errorDispatchPolicy = .allClients
		self.requiresJarEncryption = true
		self.jarSigningAlgorithms = nil
	}

	public init(clientIdSchemes: [ClientIdScheme]? = nil, responseEncryptionConfiguration: ResponseEncryptionConfiguration? = nil, preferredResponseMode: PreferredResponseMode? = nil, supportedTransactionDataTypes: [SupportedTransactionDataType] = [], validateRegistrationCertificate: Bool = true, errorDispatchPolicy: ErrorDispatchPolicy = .allClients, requiresJarEncryption: Bool = true, jarSigningAlgorithms: [JWSAlgorithm]? = nil) {
		self.clientIdSchemes = clientIdSchemes ?? Self.defaultClientIdSchemes
		self.responseEncryptionConfiguration = responseEncryptionConfiguration
		self.preferredResponseMode = preferredResponseMode
		self.supportedTransactionDataTypes = supportedTransactionDataTypes
		self.validateRegistrationCertificate = validateRegistrationCertificate
		self.errorDispatchPolicy = errorDispatchPolicy
		self.requiresJarEncryption = requiresJarEncryption
		self.jarSigningAlgorithms = jarSigningAlgorithms
	}
}

extension PreregisteredClient {
	/// Creates a preregistered verifier using an inline JSON Web Key Set.
	/// - Parameters:
	///   - clientId: The registered verifier client identifier.
	///   - verifierLegalName: The verifier name displayed to the user.
	///   - webKeys: Public keys used to verify signed authorization requests.
	///   - jarSigningAlg: The expected request signing algorithm. Defaults to RS256.
	public init(clientId: String, verifierLegalName: String, webKeys: WebKeySet, jarSigningAlg: JWSAlgorithm = JWSAlgorithm(.RS256)) {
		self.init(clientId: clientId, legalName: verifierLegalName, jarSigningAlg: jarSigningAlg, jwkSetSource: WebKeySource.passByValue(webKeys: webKeys))
	}
}
#endif
