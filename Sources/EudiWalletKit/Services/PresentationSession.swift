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
import SwiftUI
import Logging
import os
import SensitivityAttribute
import MdocDataModel18013
import MdocDataTransfer18013
import WalletStorage
import LocalAuthentication
import struct WalletStorage.Document
/// Presentation session
///
/// This class wraps the ``PresentationService`` instance, providing bindable fields to a SwifUI view
public final class PresentationSession: @unchecked Sendable, ObservableObject {
	public var presentationService: any PresentationService
	public var storageManager: StorageManager!
	public var storageService: (any DataStorageService)!
	/// Reader certificate issuer (the Common Name (CN) from the verifier's certificate)
	@Published public var readerCertIssuer: String?
	/// Reader legal name (if provided)
	@Published public var readerLegalName: String?
	/// Authentication of the current request, independent of certificate-name availability and registration warnings.
	@Published public private(set) var readerAuthenticationStatus: ReaderAuthenticationStatus = .notEvaluated
	/// Reader certificate validation message
	@Published public var readerCertValidationMessage: String?
	/// Error message when the ``status`` is in the error state.
	@Published public var uiError: WalletError?
	/// Request items selected by the user to be sent to verifier.
	@Published public var disclosedDocumentSets: [DisclosedDocumentSet] = []
	/// Status of the data transfer.
	@Published public var status: TransferStatus = .initializing
	/// Device engagement data (QR data for the BLE flow)
	@Published public var deviceEngagement: String?
	/// The verifier (wallet relying party) registration policy decoded from the WRPRC carried in the request, if any
	@Published public var wrpVerifierPolicy: WrpRegistrationPolicy?
	/// Verifier registration warnings, keyed by credential query identifier; the empty key holds request-wide warnings
	@Published public var wrpVerifierWarnings: [String:[PresentationPolicyViolation]]?
	// map of document id to (doc type, format, display name) pairs
	public var docIdToPresentInfo: [Document.ID: DocPresentInfo]!
	// map of document id to key index to use
	public var documentKeyIndexes: [Document.ID: Int]
	/// Documents offered without a usable credential. They must be renewed before a response includes them.
	public internal(set) var documentIdsNeedingRenewal = Set<Document.ID>()
	private let operationLock = OSAllocatedUnfairLock(initialState: false)
	/// User authentication required
	public var userAuthenticationRequired: Bool
	/// Local authentication context owned by the wallet and reused for every device-key operation.
	public var localAuthenticationContext: ThreadSafeAuthContext
	/// transaction logger
	public var transactionLogger: (any TransactionLogger)? {
		didSet { presentationService.transactionLogger = transactionLogger }
	}

	public init(
		presentationService: any PresentationService,
		storageManager: StorageManager? = nil,
		storageService: (any DataStorageService)? = nil,
		docIdToPresentInfo: [Document.ID: DocPresentInfo],
		documentKeyIndexes: [Document.ID: Int],
		userAuthenticationRequired: Bool,
		localAuthenticationContext: ThreadSafeAuthContext,
		transactionLogger: (any TransactionLogger)? = nil
	) {
		self.presentationService = presentationService
		self.storageManager = storageManager
		self.storageService = storageService
		self.docIdToPresentInfo = docIdToPresentInfo
		self.documentKeyIndexes = documentKeyIndexes
		self.userAuthenticationRequired = userAuthenticationRequired
		self.localAuthenticationContext = localAuthenticationContext
		self.transactionLogger = transactionLogger
		self.presentationService.transactionLogger = transactionLogger
	}

	// A response and a rematch can't overlap: credentials are counted as used with the maps of this session.
	func beginOperation() throws {
		try operationLock.withLock { inProgress in
			guard !inProgress else {
				throw WalletError(description: "A presentation operation is already in progress", code: .invalidQueryResolution)
			}
			inProgress = true
		}
	}

	func endOperation() {
		operationLock.withLock { $0 = false }
	}

	/// Publishes the options of a rematched request. A claim the user deselected stays deselected, also when its document was replaced.
	@MainActor
	func decodeRequestAgain(_ requests: [UserRequestInfo]) throws {
		var deselected = [Document.ID: Set<[String]>]()
		var deselectedInReplaced = [String: Set<[String]>]()
		for element in disclosedDocumentSets.flatMap(\.docElements) {
			deselected[element.docId, default: []].formUnion(element.deselectedPaths)
			if docIdToPresentInfo[element.docId] == nil {
				deselectedInReplaced[element.docTypeOrVct, default: []].formUnion(element.deselectedPaths)
			}
		}
		try decodeRequest(requests)
		for element in disclosedDocumentSets.flatMap(\.docElements) {
			element.deselect(deselected[element.docId] ?? deselectedInReplaced[element.docTypeOrVct] ?? [])
		}
	}

	@MainActor
	/// Decodes a presentation request
	///
	/// The ``disclosedDocumentSets`` property will be set. Additionally ``readerCertIssuer`` and ``readerCertValidationMessage`` may be set
	/// - Parameter requests: Request information
	func decodeRequest(_ requests: [UserRequestInfo]) throws {
		guard docIdToPresentInfo.count > 0 else { throw WalletError(description: "No documents added to session ", code: .noDocumentsAvailable)}
		if let service = presentationService as? OpenId4VpService {
			readerAuthenticationStatus = service.readerAuthenticationStatus
		} else {
			let results = requests.flatMap { $0.readerAuthResults.values }
			if !results.isEmpty, results.allSatisfy(\.isValidated) {
				readerAuthenticationStatus = .authenticated
			} else if results.contains(where: { !$0.isValidated && ($0.authBytes != nil || $0.certificateChain != nil) }) {
				readerAuthenticationStatus = .failed
			} else {
				// Optional reader authentication may be absent with an informational message.
				readerAuthenticationStatus = .notEvaluated
			}
		}
		// show the items as checkboxes
		disclosedDocumentSets.removeAll()
		for request in requests {
			var disclosedElements = [DocElements]()
			for (docId, docPresentInfo) in docIdToPresentInfo {
				let docType = docPresentInfo.docType
				let requestFormat = request.docDataFormats[docId] ?? request.docDataFormats[docType]  ?? request.docDataFormats.first(where: { OpenId4VpUtils.vctToDocTypeMatch($0.key, docType)})?.value
				if requestFormat != docPresentInfo.docDataFormat  { continue }
				switch requestFormat {
					case .cbor:
						guard case let .msoMdoc(issuerSigned) = docPresentInfo.typedData else { continue }
						guard let docItemsRequested = request.itemsRequested[docId] ?? request.itemsRequested[docType] else { continue }
						let msoElements = issuerSigned.extractMsoMdocElements(docId: docId, docType: docType, displayName: docPresentInfo.displayName, docClaims: docPresentInfo.docClaims, itemsRequested: docItemsRequested)
						disclosedElements.append(.msoMdoc(msoElements))
					case .sdjwt:
						guard case let .sdJwt(signedSdJwt) = docPresentInfo.typedData else { continue }
						guard let sdItemsRequested = request.itemsRequested[docId] ?? request.itemsRequested[docType] else { continue }
						let sdJwtElements = signedSdJwt.extractSdJwtElements(docId: docId, vct: docType, displayName: docPresentInfo.displayName, docClaims: docPresentInfo.docClaims, itemsRequested: sdItemsRequested)
						guard let sdJwtElements else { continue }
						disclosedElements.append(.sdJwt(sdJwtElements))
					default: logger.error("Unsupported format \(docPresentInfo.docDataFormat)", metadata: ["document.id": "\(docId, sensitivity: .sensitive)"])
				}
			}
			let authResult = request.defaultReaderAuthResult
			readerCertIssuer = authResult?.certificateIssuer
			readerCertValidationMessage = authResult?.validationMessage
			readerLegalName = readerAuthenticationStatus == .authenticated ? authResult?.legalName : nil
			// TODO: localizationKey is kept for backward compatibility — clients can migrate to use `code` instead
			if disclosedElements.count == 0 { throw WalletError(description: Self.notAvailableStr, localizationKey: "request_data_no_document", code: .noDocumentsAvailable) }
			let warningsKey = if presentationService.flow == .ble { presentationService.wrpVerifierWarnings?.keys.first(where: { !$0.isEmpty }) } else { request.requestName }
			let warningSet: [PresentationPolicyViolation]? = if let warnings = presentationService.wrpVerifierWarnings, let warningsKey { warnings[warningsKey] } else { nil }
			let transactions = (presentationService as? OpenId4VpService)?.transactionDataByRequest[request.requestName ?? ""] ?? [:]
			let openIdService = presentationService as? OpenId4VpService
			let selections = openIdService?.credentialSelections[request.requestName ?? ""] ?? []
			disclosedDocumentSets.append(DisclosedDocumentSet(docElements: disclosedElements, warnings: warningSet, transactionData: transactions, requestName: request.requestName,
				credentialSelections: selections, credentialQueries: openIdService?.dcql.map { CredentialQuerySelection.metadata($0, option: selections) } ?? [],
				credentialSets: openIdService?.dcql?.credentialSets))
		} // next request
		wrpVerifierPolicy = presentationService.wrpVerifierPolicy
		wrpVerifierWarnings = presentationService.wrpVerifierWarnings
		status = .requestReceived
	}

	static let notAvailableStr = "The requested document is not available in your EUDI Wallet. Please contact the authorised issuer for further information."

	/// Start QR engagement to be presented to verifier
	///
	/// On success ``deviceEngagement`` published variable will be set with the result and ``status`` will be ``.qrEngagementReady``
	/// On error ``uiError`` will be filled and ``status`` will be ``.error``
	public func startQrEngagement() async throws {
		// TODO: localizationKey is kept for backward compatibility — clients can migrate to use `code` instead
		if docIdToPresentInfo.count == 0 { await setError(Self.notAvailableStr, localizationKey: "request_data_no_document", code: .noDocumentsAvailable); return }
		do {
			let data = try await presentationService.startQrEngagement(secureAreaName: nil, keyOptions: KeyOptions(curve: .P256, accessControl: .empty))
			await MainActor.run {
				deviceEngagement = data
				status = .qrEngagementReady
			}
		} catch {
			let walletCode = Self.mapTransferError(error) ?? .internalError
			await setError(error.localizedDescription, code: walletCode, innerError: error)
		}
	}

	/// Maps transfer-layer errors (MdocDataTransfer18013.ErrorCode) to structured WalletError.Code
	static func mapTransferError(_ error: Error) -> WalletError.Code? {
		let nsError = error as NSError
		guard let errorCode = ErrorCode(rawValue: nsError.code) else { return nil }
		switch errorCode {
		case .bleNotAuthorized: return .bleNotAuthorized
		case .bleNotSupported: return .bleNotSupported
		default: return nil
		}
	}

	@MainActor
	func setError(_ description: String, localizationKey: String? = nil, code: WalletError.Code, innerError: Error? = nil) {
		uiError = WalletError(description: description, localizationKey: localizationKey, code: code, innerError: innerError)
		status = .error
	}

	/// Receive request from verifer
	///
	/// The request is futher decoded internally. See also ``decodeRequest(_:)``
	/// On success ``disclosedDocumentSets`` published variable will be set  and ``status`` will be ``.requestReceived``
	/// On error ``uiError`` will be filled and ``status`` will be ``.error``
	/// - Returns: A request object
	public func receiveRequest() async -> [UserRequestInfo]? {
		await MainActor.run {
			readerAuthenticationStatus = .notEvaluated
			readerCertIssuer = nil; readerCertValidationMessage = nil; readerLegalName = nil
			disclosedDocumentSets.removeAll()
			wrpVerifierPolicy = nil; wrpVerifierWarnings = nil
			uiError = nil
		}
		await presentationService.persistTransactionLog()
		do {
			let request = try await presentationService.receiveRequest()
			await presentationService.persistTransactionLog()
			do {
				try await decodeRequest(request)
			} catch {
				await (presentationService as? OpenId4VpService)?.dispatchUnsatisfiableRequest()
				throw error
			}
			return request
		} catch {
			TransactionLogUtils.withResult(.notCompleted, reason: error.localizedDescription, transactionLog: &presentationService.transactionLog)
			await presentationService.persistTransactionLog()
			let walletError = error as? WalletError
			await MainActor.run {
				readerAuthenticationStatus = .failed
				readerLegalName = nil
				disclosedDocumentSets.removeAll()
				if let service = presentationService as? OpenId4VpService {
					readerCertIssuer = service.readerCertificateIssuer.map(MdocHelpers.getCN(from:))
					readerCertValidationMessage = service.readerCertificateValidationMessage
				}
			}
			await setError(error.localizedDescription, localizationKey: walletError?.localizationKey, code: walletError?.code ?? .internalError, innerError: error)
			return nil
		}
	}

	func updateKeyBatchInfoAndDeleteCredentialIfNeeded(presentedIds: [Document.ID], zkpDocumentIds: [Document.ID]?) async throws {
		for (id, dpi) in docIdToPresentInfo where presentedIds.contains(id) {
			if let zkpDocumentIds, zkpDocumentIds.contains(id) { continue }
			let secureArea = try SecureAreaRegistry.shared.get(name: dpi.secureAreaName)
			guard let keyIndex = documentKeyIndexes[id] else { continue }
			let newKeyBatchInfo = try await secureArea.updateKeyBatchInfo(id: id, keyIndex: keyIndex)
			if newKeyBatchInfo.credentialPolicy == .oneTimeUse {
				try await storageService?.deleteDocumentCredential(id: id, index: keyIndex)
				try await secureArea.deleteKeyBatch(id: id, startIndex: keyIndex, batchSize: 1)
				if let storageManager {
					let usage = try? StorageManager.credentialsUsageCount(for: newKeyBatchInfo, credentialBatchSize: dpi.credentialBatchSize)
					await storageManager.setUsageCount(usage, id: id)
				}
			}
		}
	}

	/// Send response to verifier
	/// - Parameters:
	///   - userAccepted: Whether user confirmed to send the response
	///   - itemsToSend: Data to send organized into a hierarchy of doc.types and namespaces
	///   - deviceNameSpacesToSend: Optional device-signed namespaces to include in the response
	///   - onCancel: Action to perform if the user cancels the biometric authentication
	///   - onSuccess: Callback invoked on successful response with an optional redirect URL
	public func sendResponse(userAccepted: Bool, itemsToSend: RequestItems, deviceNameSpacesToSend: RequestDeviceNameSpaces? = nil, requestName: String? = nil, onCancel: (() -> Void)? = nil, onSuccess: (@Sendable (URL?) -> Void)? = nil) async throws {
		if userAccepted, !documentIdsNeedingRenewal.isDisjoint(with: itemsToSend.keys) {
			throw WalletError(description: "A selected document must be renewed before it is presented", code: .documentNeedsRenewal)
		}
		let isOpenId4Vp = presentationService is OpenId4VpService
		if isOpenId4Vp { try beginOperation() }
		defer { if isOpenId4Vp { endOperation() } }
		do {
			if presentationService is OpenId4VpService {
				let authentication = await MainActor.run { readerAuthenticationStatus }
				guard authentication == .authenticated || authentication == .authenticatedWithUntrustedCertificate || authentication == .notApplicable else {
					throw WalletError(description: "No successfully decoded presentation request", code: .notSecuredRequest)
				}
			}
			await MainActor.run { status = .userSelected }
			let action = { [self] in
				if let service = presentationService as? OpenId4VpService {
					try await service.sendResponse(userAccepted: userAccepted, itemsToSend: itemsToSend,
						deviceNameSpacesToSend: deviceNameSpacesToSend, authenticationContext: localAuthenticationContext, requestName: requestName, onSuccess: onSuccess)
				} else {
					try await presentationService.sendResponse(userAccepted: userAccepted, itemsToSend: itemsToSend,
						deviceNameSpacesToSend: deviceNameSpacesToSend, authenticationContext: localAuthenticationContext, onSuccess: onSuccess)
				}
				return true
			}
			let didSend = try await EudiWallet.authorizedAction(action: action, disabled: !userAuthenticationRequired || !userAccepted,
				dismiss: { onCancel?() }, localizedReason: NSLocalizedString("authenticate_to_share_data", comment: ""), authenticationContext: localAuthenticationContext)
			guard didSend == true else {
				TransactionLogUtils.withResult(.notCompleted, reason: "User cancelled authentication", transactionLog: &presentationService.transactionLog)
				await presentationService.persistTransactionLog()
				return
			}
			await presentationService.persistTransactionLog()
			let completed = presentationService.transactionLog.transactionResult == .completed
			let presentedIds: [String]
			if let bleService = presentationService as? BlePresentationService {
				presentedIds = bleService.documentIds + (bleService.zkpDocumentIds ?? [])
			} else if let openIdService = presentationService as? OpenId4VpService {
				presentedIds = openIdService.presentedDocumentIds
			} else {
				presentedIds = completed ? Array(itemsToSend.keys) : []
			}
			try await updateKeyBatchInfoAndDeleteCredentialIfNeeded(presentedIds: presentedIds, zkpDocumentIds: presentationService.zkpDocumentIds)
			guard completed else { return }
			await MainActor.run { status = .responseSent; storageManager?.objectWillChange.send() }
			await presentationService.persistTransactionLog()
		} catch {
			let walletError = error as? WalletError
			await setError(error.localizedDescription, code: walletError?.code ?? .internalError, innerError: error)
			// A storage/usage-counter error after successful dispatch does not undo the presentation.
			if presentationService.transactionLog.transactionResult != .completed {
				TransactionLogUtils.withResult(.notCompleted, reason: error.localizedDescription, transactionLog: &presentationService.transactionLog)
			}
			await presentationService.persistTransactionLog()
			throw error
		}
	}

	/// Wait for disconnect

	/// If current status is not `responseSent` this method will return immediately, otherwise it will wait for disconnection and set status to `disconnected`
	public func waitForDisconnect() async {
		logger.info("Wait for disconnect, current status: \(status)")
		if status != .responseSent {
			logger.warning("This method should be called after response has been sent")
			return
		}
		do {
			try await presentationService.waitForDisconnect()
			await MainActor.run { status = .disconnected }
		} catch {
			await setError(error.localizedDescription, code: .internalError, innerError: error)
		}

	}


}
