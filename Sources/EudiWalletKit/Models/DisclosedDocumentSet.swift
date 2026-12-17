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
#if openid4vp
import OpenID4VP
import OrderedCollections
#endif

/// A set of documents that can be disclosed in response to a single presentation request.
///
/// When a verifier request is decoded, the wallet builds one instance per request,
/// containing the matching stored documents with the elements the user can select to disclose,
/// together with any policy warnings raised while validating the request against the
/// relying party's registration policy.
///
/// Instances are published by ``PresentationSession/disclosedDocumentSets`` for the UI
/// to present the selectable items to the user.
public struct DisclosedDocumentSet {
	/// The requested elements of each matching document, grouped per document and format (mso-mdoc or SD-JWT).
	public let docElements: [DocElements]
	/// Pass this option identifier back when sending a response.
	public let requestName: String?
	/// Violations of the relying party's registration policy detected for this request.
	/// The presentation can still proceed; these are surfaced to the user as warnings.
	public let warnings: [PresentationPolicyViolation]?
	#if openid4vp
	/// Transactions to show before consent, keyed by the initially assigned wallet document.
	/// After a credential subset is chosen, authorization is reassigned to the documents sent.
	public let transactionData: [String: [PresentationTransactionData]]

	/// Maps wallet document IDs to every DCQL query they answer in this option.
	public let credentialSelections: CredentialSelectionSet
	/// DCQL query constraints. Empty for proximity presentations.
	public let credentialQueries: [CredentialQuerySelection]
	/// Original credential-set alternatives and their required flags, when present.
	public let credentialSets: [CredentialSetQuery]?
	#endif

	#if openid4vp
	/// Creates a disclosed document set.
	/// - Parameters:
	///   - docElements: The requested elements of each matching document.
	///   - warnings: Registration-policy violations to surface to the user.
	public init(docElements: [DocElements], warnings: [PresentationPolicyViolation]?, transactionData: [String: [PresentationTransactionData]] = [:], requestName: String? = nil, credentialSelections: CredentialSelectionSet = [], credentialQueries: [CredentialQuerySelection] = [], credentialSets: [CredentialSetQuery]? = nil) {
		self.credentialSelections = credentialSelections
		self.credentialQueries = credentialQueries
		self.credentialSets = credentialSets
		self.docElements = docElements
		self.requestName = requestName
		self.warnings = warnings
		self.transactionData = transactionData
	}
	#else
	public init(docElements: [DocElements], warnings: [PresentationPolicyViolation]?, requestName: String? = nil) {
		self.docElements = docElements
		self.requestName = requestName
		self.warnings = warnings
	}
	#endif
}
