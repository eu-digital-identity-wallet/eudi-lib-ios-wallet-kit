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
import SwiftCBOR
import MdocDataModel18013
import WalletStorage
import Logging
import SensitivityAttribute
import eudi_lib_sdjwt_swift

/// Storage manager. Provides services and view models
public final class StorageManager: ObservableObject, @unchecked Sendable {
	/// A static constant array containing known document types.
	/// This array includes document types from `EuPidModel` and `IsoMdlModel`.
	/// - Note: The document types included are `euPidDocType` and `isoDocType`.
	public static let knownDocTypes = [EuPidModel.euPidDocType, IsoMdlModel.isoDocType]
	/// A published property that holds an array of decoded documents conforming to the `DocClaimsModel` protocol.
	/// - Note: The `@Published` property wrapper is used to allow SwiftUI views to automatically update when the value changes.
	@Published public private(set) var docModels: [DocClaimsModel] = []
	/// - Note: This property is used to store documents that are deferred for later processing.
	@Published public private(set) var deferredDocuments: [WalletStorage.Document] = []
	/// A published property that holds an array of pending documents.
	@Published public private(set) var pendingDocuments: [WalletStorage.Document] = []
	var storageService: any DataStorageService
	/// Whether wallet currently has loaded data
	@Published public private(set) var hasData: Bool = false
	/// Count of documents loaded in the wallet
	@Published public private(set) var docCount: Int = 0
	/// Error object with localized message
	@Published public var uiError: WalletError?
	var modelFactory: (any DocClaimsDecodableFactory)?

	public init(storageService: any DataStorageService, modelFactory: (any DocClaimsDecodableFactory)? = nil) {
		self.storageService = storageService
		self.modelFactory = modelFactory
	}

	func refreshPublishedVars() async {
		await MainActor.run {
			hasData = !docModels.isEmpty || !deferredDocuments.isEmpty || !pendingDocuments.isEmpty
			docCount = docModels.count
		}
	}

	/// Refreshes the document models with the specified status.
	///
	/// - Parameters:
	///   - docs: An array of `WalletStorage.Document` objects to be refreshed.
	///   - docStatus: The status of the documents.
	private func refreshDocModels(_ docs: [WalletStorage.Document], uiCulture: String?, docStatus: WalletStorage.DocumentStatus) async {
		switch docStatus {
		case .issued:
			let models = await docs.asyncCompactMap { d -> DocClaimsModel? in
				let mdoc = Self.toClaimsModel(doc:d, uiCulture: uiCulture, modelFactory: modelFactory)
				if let mdoc { mdoc.credentialsUsageCounts = try? await Self.getCredentialsUsageCount(id: d.id, secureAreaName: mdoc.secureAreaName, docKeyInfo: DocKeyInfo(from: d.docKeyInfo)) }
				return mdoc
			}
			await MainActor.run { docModels = models }
		case .deferred:
			await MainActor.run { deferredDocuments = docs }
		case .pending:
			await MainActor.run { pendingDocuments = docs }
		}
	}

	private func refreshDocModel(_ doc: WalletStorage.Document, uiCulture: String?, docStatus: WalletStorage.DocumentStatus) async {
		if docStatus == .issued && docModels.first(where: { $0.id == doc.id}) == nil ||
			docStatus == .deferred && deferredDocuments.first(where: { $0.id == doc.id}) == nil ||
			docStatus == .pending && pendingDocuments.first(where: { $0.id == doc.id}) == nil {
			_ = await appendDocModel(doc, uiCulture: uiCulture)
		}
	}

	@discardableResult func appendDocModel(_ doc: WalletStorage.Document, uiCulture: String?) async -> DocClaimsModel? {
		switch doc.status {
		case .issued:
			let mdoc: DocClaimsModel? = Self.toClaimsModel(doc: doc, uiCulture: uiCulture, modelFactory: modelFactory)
			if let mdoc {
				mdoc.credentialsUsageCounts = try? await Self.getCredentialsUsageCount(id: doc.id, secureAreaName: mdoc.secureAreaName, docKeyInfo: DocKeyInfo(from: doc.docKeyInfo))
				await MainActor.run { docModels.append(mdoc) }
			} else { logger.error("Could not decode document claims", metadata: ["document.type": "\(String(describing: doc.docType), sensitivity: .sensitive)"]) }
			return mdoc
		case .deferred:
			await MainActor.run {
				if let index = deferredDocuments.firstIndex(where: { $0.id == doc.id }) {
					deferredDocuments[index] = doc
				} else {
					deferredDocuments.append(doc)
				}
			}
			return nil
		case .pending:
			await MainActor.run { pendingDocuments.append(doc) }
			return nil
		}
	}

	func removePendingOrDeferredDoc(id: String) async throws {
		if let index = pendingDocuments.firstIndex(where: { $0.id == id }) {
			_ = await MainActor.run { pendingDocuments.remove(at: index) }
			await refreshPublishedVars()
		}
		if deferredDocuments.firstIndex(where: { $0.id == id }) != nil {
			try await deleteDocument(id: id, status: .deferred)
		}
	}

	/// Set usage count for a document (for caching/logging purposes)
	/// - Parameters:
	///   - usageCount: The usage count information
	///   - id: The document identifier
	@MainActor
	public func setUsageCount(_ usageCount: CredentialsUsageCounts?, id: String) {
		let docModel = docModels.first(where: { $0.id == id })
		guard docModel?.credentialsUsageCounts != usageCount else { return }
		docModel?.credentialsUsageCounts = usageCount
	}

	/// Refresh usage counters for currently loaded issued document models.
	///
	/// This updates each model's `credentialsUsageCounts` from secure area key batch info.
	/// When a value changes, assigning through `setUsageCount` updates the model's
	/// published property so observers of the `DocClaimsModel` are notified.
	public func refreshUsageCounters() async throws {
		let modelInfos = await MainActor.run { docModels.map { ($0.id, $0.secureAreaName) } }
		guard !modelInfos.isEmpty else { return }
		let documents = try await storageService.loadDocuments(status: .issued) ?? []
		let keyInfoByID = Dictionary(documents.map { ($0.id, DocKeyInfo(from: $0.docKeyInfo)) }, uniquingKeysWith: { first, _ in first })
		for (id, secureAreaName) in modelInfos {
			let usageCount = try await Self.getCredentialsUsageCount(id: id, secureAreaName: secureAreaName, docKeyInfo: keyInfoByID[id] ?? nil)
			await setUsageCount(usageCount, id: id)
		}
	}

	/// Converts a `WalletStorage.Document` to an `DocClaimsModel` model using an optional `MdocModelFactory`.
	///
	/// - Parameters:
	///   - doc: The `WalletStorage.Document` to be converted.
	///   - modelFactory: An optional factory conforming to `MdocModelFactory` to create the model. Defaults to `nil`.
	///
	/// - Returns: An optional `DocClaimsModel` model created from the given document.
	public static func toClaimsModel(doc: WalletStorage.Document, uiCulture: String?, modelFactory: (any DocClaimsDecodableFactory)? = nil) -> DocClaimsModel? {
		let model: DocClaimsModel? = switch doc.docDataFormat {
		case .cbor: toCborMdocModel(doc: doc, uiCulture: uiCulture, modelFactory: modelFactory)
		case .sdjwt: SdJwtUtils.toSdJwtDocModel(doc: doc, uiCulture: uiCulture, modelFactory: modelFactory)
		}
		guard let model else { return nil }
		return reorderDocClaimsByMetadata(model, doc: doc, uiCulture: uiCulture)
	}

	public static func toCborMdocModel(doc: WalletStorage.Document, uiCulture: String?, modelFactory: (any DocClaimsDecodableFactory)? = nil) -> DocClaimsModel? {
		guard let (d, _, _, _) = doc.getDataForTransfer() else { return nil }
		guard let iss = try? IssuerSigned(data: d.1.bytes) else { logger.error("Could not decode IssuerSigned"); return nil }
		let docMetadata = DocMetadata(from: doc.metadata)
		let docKeyInfo = DocKeyInfo(from: doc.docKeyInfo) ?? .default
		let md = docMetadata?.getMetadata(uiCulture: uiCulture)
		let cmd = md?.claimMetadata?.convertToCborClaimMetadata(uiCulture)
		let credentialIssuerIdentifier = md?.credentialIssuerIdentifier
		let configurationIdentifier = md?.configurationIdentifier
		let statusList = iss.issuerAuth.statusList
		let configuration = DocClaimsModelConfiguration(id: d.0, createdAt: doc.createdAt, docType: doc.docType, displayName: md?.displayName, display: md?.display, issuerDisplay: md?.issuerDisplay, credentialIssuerIdentifier: credentialIssuerIdentifier, configurationIdentifier: configurationIdentifier, validFrom: iss.validFrom, validUntil: iss.validUntil, statusList: statusList, credentialsUsageCounts: nil, credentialPolicy: docKeyInfo.credentialPolicy, secureAreaName: docKeyInfo.secureAreaName, modifiedAt: doc.modifiedAt, docClaims: [], docDataFormat: .cbor, hashingAlg: nil)
		var retModel: DocClaimsModel? = modelFactory?.makeClaimsDecodableFromCbor(configuration: configuration, issuerSigned: iss, displayNames: cmd?.displayNames, mandatory: cmd?.mandatory)
		if retModel == nil {
			let defModel: DocClaimsModel? = switch doc.docType {
			case EuPidModel.euPidDocType: EuPidModel(configuration: configuration, issuerSigned: iss, displayNames: cmd?.displayNames, mandatory: cmd?.mandatory)
			case IsoMdlModel.isoDocType: IsoMdlModel(configuration: configuration, issuerSigned: iss, displayNames: cmd?.displayNames, mandatory: cmd?.mandatory)
			default: nil
			}
			retModel = defModel ?? DocClaimsModel(configuration: configuration, issuerSigned: iss, displayNames: cmd?.displayNames, mandatory: cmd?.mandatory)
		}
		return retModel
	}

	static func reorderDocClaimsByMetadata(_ model: DocClaimsModel, doc: WalletStorage.Document, uiCulture: String?) -> DocClaimsModel {
		let docMetadata = DocMetadata(from: doc.metadata)
		guard let claimMetadata = docMetadata?.getMetadata(uiCulture: uiCulture).claimMetadata, !claimMetadata.isEmpty else { return model }

		// Build order map: claim path string -> position in metadata
		var claimOrderMap = [String: Int]()
		for (index, meta) in claimMetadata.enumerated() {
			let pathKey = meta.claimPath.joined(separator: "/").replacingOccurrences(of: "//", with: "/")
			if claimOrderMap[pathKey] == nil {
				claimOrderMap[pathKey] = index
			}
		}
		// Sort docClaims by metadata order, preserving original position for unmatched claims
		let reorderedClaims = model.docClaims.enumerated().sorted { lhs, rhs in
			let lhsPath = lhs.element.path.joined(separator: "/").replacingOccurrences(of: "//", with: "/")
			let rhsPath = rhs.element.path.joined(separator: "/").replacingOccurrences(of: "//", with: "/")
			let lhsOrder = claimOrderMap[lhsPath] ?? Int.max
			let rhsOrder = claimOrderMap[rhsPath] ?? Int.max
			if lhsOrder != rhsOrder { return lhsOrder < rhsOrder }
			return lhs.offset < rhs.offset
		}.enumerated().map { newOrder, pair in
			var claim = pair.element
			claim.order = newOrder
			return claim
		}.sorted(using: KeyPathComparator(\.order))
		let configuration = DocClaimsModelConfiguration(from: model).withDocClaims(reorderedClaims)
		return DocClaimsModel(configuration: configuration)
	}

	/// Expiry of a stored document, whether or not its credentials are used up.
	static func validUntil(doc: WalletStorage.Document) -> Date? {
		switch doc.docDataFormat {
		case .cbor: (try? IssuerSigned(data: doc.data.bytes))?.validUntil
		case .sdjwt: SdJwtUtils.recreateSdJwtClaims(docData: doc.data)?.json["exp"].double.map { Date(timeIntervalSince1970: $0) }
		}
	}

	public func getDocIdsToPresentInfo(documents: [WalletStorage.Document]? = nil) async throws -> [String: DocPresentInfo] {
		try await getDocIdsToPresentInfo(documents: documents, includingIds: [], uiCulture: nil)
	}

	/// - Parameters:
	///   - includingIds: Documents to include even if they have no credential left.
	///   - uiCulture: Language for documents whose cached model is missing or outdated.
	func getDocIdsToPresentInfo(documents: [WalletStorage.Document]?, includingIds: Set<String>, uiCulture: String?) async throws -> [String: DocPresentInfo] {
		let docs = if let documents { documents } else { try? await storageService.loadDocuments(status: .issued) }
		let dictValues = await (docs ?? []).asyncCompactMap { doc -> (String, DocPresentInfo)? in
			let cached = docModels.first { $0.id == doc.id && $0.createdAt == doc.createdAt && $0.modifiedAt == doc.modifiedAt }
			guard let m = cached ?? Self.toClaimsModel(doc: doc, uiCulture: uiCulture, modelFactory: modelFactory), let dki = DocKeyInfo(from: doc.docKeyInfo) else { return nil }
			guard let usage = try? await Self.getCredentialsUsageCount(id: m.id, secureAreaName: dki.secureAreaName, docKeyInfo: dki),
				usage.remaining > 0 || includingIds.contains(m.id) else { return nil }
			let docTypedData: DocTypedData? = switch m.docDataFormat {
				case .cbor: if let iss = try? IssuerSigned(data: doc.data.bytes) { .msoMdoc(iss) } else { nil }
				case .sdjwt: if let serString = String(data: doc.data, encoding: .utf8), let sd = try? CompactParser().getSignedSdJwt(serialisedString: serString) { .sdJwt(sd) } else { nil }
			}
			guard let docTypedData else { return nil }
			let presentInfo = DocPresentInfo(docType: m.docType, secureAreaName: dki.secureAreaName, docDataFormat: m.docDataFormat,
				displayName: m.displayName, docClaims: m.docClaims, typedData: docTypedData, credentialBatchSize: dki.batchSize)
			return (m.id, presentInfo)
		}
		return Dictionary(uniqueKeysWithValues: dictValues)
	}

	public func hasAnyCredential(id: String) async throws -> Bool {
		let uc = try await getCredentialsUsageCount(id: id)
		return uc == nil || uc!.remaining > 0
	}

	public func getCredentialsUsageCount(id: String) async throws -> CredentialsUsageCounts? {
		let document = try await storageService.loadDocuments(status: .issued)?.first { $0.id == id }
		let docKeyInfo = DocKeyInfo(from: document?.docKeyInfo)
		let secureAreaName = docKeyInfo?.secureAreaName ?? getDocumentModel(id: id)?.secureAreaName
		return try await Self.getCredentialsUsageCount(id: id, secureAreaName: secureAreaName, docKeyInfo: docKeyInfo)
	}

	public static func getCredentialsUsageCount(id: String, secureAreaName: String?) async throws -> CredentialsUsageCounts? {
		try await getCredentialsUsageCount(id: id, secureAreaName: secureAreaName, docKeyInfo: nil)
	}

	private static func getCredentialsUsageCount(id: String, secureAreaName: String?, docKeyInfo: DocKeyInfo?) async throws -> CredentialsUsageCounts {
		let keyBatch = try await SecureAreaRegistry.shared.get(name: secureAreaName).getKeyBatchInfo(id: id)
		return try credentialsUsageCount(for: keyBatch, credentialBatchSize: docKeyInfo?.batchSize)
	}

	static func credentialsUsageCount(for keyBatch: KeyBatchInfo, credentialBatchSize: Int?) throws -> CredentialsUsageCounts {
		let counts = keyBatch.usedCounts.prefix(max(0, credentialBatchSize ?? keyBatch.batchSize))
		let remaining = keyBatch.credentialPolicy == .rotateUse ? counts.count : counts.count { $0 == 0 }
		return try CredentialsUsageCounts(total: counts.count, remaining: remaining)
	}

	/// Load documents from storage
	///
	/// Internally sets the ``docModels``,  ``mdlModel``, ``pidModel`` variables
	/// - Returns: An array of ``WalletStorage.Document`` objects
	@discardableResult public func loadDocuments(status: WalletStorage.DocumentStatus, uiCulture: String?) async throws -> [WalletStorage.Document]?  {
		do {
			guard let docs = try await storageService.loadDocuments(status: status) else { return nil }
			await loadDocumentModels(docs, status: status, uiCulture: uiCulture)
			return docs
		} catch {
			await setError(error)
			throw error
		}
	}

	func loadDocumentModels(_ docs: [WalletStorage.Document], status: WalletStorage.DocumentStatus, uiCulture: String?) async {
		let localizedDocs = docs.map { document in
			let displayName = document.getDisplayName(uiCulture)
			return WalletStorage.Document(id: document.id, docType: document.docType, docDataFormat: document.docDataFormat, data: document.data, docKeyInfo: document.docKeyInfo, createdAt: document.createdAt, modifiedAt: document.modifiedAt, metadata: document.metadata, displayName: displayName, status: document.status)
		}
		await refreshDocModels(localizedDocs, uiCulture: uiCulture, docStatus: status)
		await refreshPublishedVars()
	}

	/// Load a document from storage
	///
	/// - Returns: A ``WalletStorage.Document`` object
	/// - Parameter id: Identifier of document to load
	/// - Parameter status: Status of document to load
	@discardableResult public func loadDocument(id: String, uiCulture: String?, status: DocumentStatus) async throws -> WalletStorage.Document?  {
		do {
			guard let doc = try await storageService.loadDocument(id: id, status: status) else { return nil }
			await refreshDocModel(doc, uiCulture: uiCulture, docStatus: status)
			await refreshPublishedVars()
			return doc
		} catch {
			await setError(error)
			throw error
		}
	}

	func getTypedDoc<T>(of: T.Type = T.self) -> T? where T: DocClaimsModel {
		docModels.first(where: { type(of: $0) == of}) as? T
	}

	func getTypedDocs<T>(of: T.Type = T.self) -> [T] where T: DocClaimsModel {
		docModels.filter({ type(of: $0) == of}).map { $0 as! T }
	}

	/// Get document model by index
	/// - Parameter index: Index in array of loaded models
	/// - Returns: The ``DocClaimsModel`` model
	func getDocumentModel(index: Int) -> DocClaimsModel? {
		guard index < docModels.count else { return nil }
		return docModels[index]
	}

	/// Get document model by id
	/// - Parameter id: The id of the document model to retrieve
	/// - Returns: The ``DocClaimsModel`` model
	public func getDocumentModel(id: String) ->  DocClaimsModel? {
		guard let i = docModels.map(\.id).firstIndex(of: id) else { return nil }
		return getDocumentModel(index: i)
	}

	/// Retrieves document models of a specified type.
	///
	/// - Parameter docType: A string representing the type of document to retrieve.
	/// - Returns: An array of objects conforming to the `DocClaimsModel` protocol.
	public func getDocumentModels(docType: String) -> [DocClaimsModel] {
		return (0..<docModels.count).compactMap { i in
			guard docModels[i].docType == docType else { return nil }
			return getDocumentModel(index: i)
		}
	}

	/// Delete document by id

	/// Deletes a document with the specified ID and status.
	/// - Parameters:
	///   - id: The unique identifier of the document to be deleted.
	///   - status: The current status of the document.
	///
	/// - Throws: An error if the document could not be deleted.
	public func deleteDocument(id: String, status: DocumentStatus) async throws {
		let index = switch status {
			case .issued: docModels.firstIndex(where: { $0.id == id});
			case .pending: pendingDocuments.firstIndex(where: { $0.id == id});
			default: deferredDocuments.firstIndex(where: { $0.id == id})
			}
		guard let index else { throw WalletError(description: "Document to delete \(id) not found", code: .storageError) }
		do {
			// A pending document is kept in memory only.
			if status != .pending { try await storageService.deleteDocument(id: id, status: status) }
			if status == .issued {
				_ = await MainActor.run { docModels.remove(at: index) }
			}
			else if status == .pending { _ = await MainActor.run { pendingDocuments.remove(at: index) }}
			else if status == .deferred { _ = await MainActor.run { deferredDocuments.remove(at: index) }}
			await refreshPublishedVars()
		} catch {
			await setError(error)
			throw error
		}
	}

	/// Delete documents
	/// - Parameter status: Status of documents to delete
	public func deleteDocuments(status: DocumentStatus) async throws {
		do {
			try await storageService.deleteDocuments(status: status)
			if status == .issued {
				await MainActor.run { docModels = [] }
			} else if status == .pending {
				await MainActor.run { pendingDocuments.removeAll(keepingCapacity:false) }
			} else if status == .deferred {
				await MainActor.run { deferredDocuments.removeAll(keepingCapacity:false) }
			}
			await refreshPublishedVars()
		} catch {
			await setError(error)
			throw error
		}
	}

	func setError(_ error: Error) async {
		await MainActor.run { uiError = WalletError(description: error.localizedDescription, code: .storageError, innerError: error) }
	}

}
