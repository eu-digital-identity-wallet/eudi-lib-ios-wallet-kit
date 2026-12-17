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
import SensitivityAttribute
import SwiftCBOR
import MdocDataModel18013
import MdocSecurity18013
import MdocDataTransfer18013
import X509
import struct WalletStorage.Document
#if openid4vp
import struct OpenID4VP.ClaimPath
import enum OpenID4VP.DCQLClaimValue
#endif

/// Implements proximity attestation presentation with QR to BLE data transfer

/// Implementation is based on the ISO/IEC 18013-5 specification

public final class BlePresentationService: @unchecked Sendable, PresentationService {
	var bleTranport: any MdocBleTransport
	var bleServer: (any MdocBleTransport)?
	let bleTransferMode: BleTransferMode
	public var status: TransferStatus = .initialized
	var isPeripheralManagerPoweredOn = false
	var isCentralManagerPoweredOn = false
	var continuationPowerOn: CheckedContinuation<Void, Error>?
	var continuationRequest: CheckedContinuation<UserRequestInfo, Error>?
	var responsePreparationError: Error?
	var preparedClaims: [ClaimInfo] = []
	var responseIncludesAllSelectedClaims = false
	var continuationDisconnect: CheckedContinuation<Void, Error>?
    /// Continuation for awaiting L2CAP PSM publication
    var psm: UInt16?
	var request: UserRequestInfo?
	var readBuffer = Data()
	public var wrpVerifierPolicy: WrpRegistrationPolicy?
	public var wrpVerifierWarnings: [String: [PresentationPolicyViolation]]?
	public var transactionLogger: (any TransactionLogger)?
	public var transactionLog: TransactionEntry
	public var documentIds: [Document.ID] = []
	public var zkpDocumentIds: [Document.ID]?
	public var flow: FlowType { .ble }
	public var deviceEngagement: DeviceEngagement?
	/// The handover in the session transcript. QR engagement uses null (the default).
	/// NFC static handover uses [Handover Select message, null] (ISO/IEC 18013-5, 9.1.5.1).
	public var handOver: CBOR = BleTransferMode.QRHandover
	public var deviceRequest: DeviceRequest?
	public var sessionEncryption: SessionEncryption?
	public var docs: [String: IssuerSigned]!
	public var docMetadata: [String: Data?]!
	public var trustValidator: any CertificateTrustValidator
	public let readerPolicy: TrustPolicy
	/// Validator for the relying party registration certificate carried in the device request
	let wrpRegistrationValidator: WrpVpRegistrationValidator?
	public var privateKeyObjects: [String: CoseKeyPrivate]!
	public var dauthMethod: DeviceAuthMethod
	/// COSE algorithm used for mdoc device signatures
	public let deviceAlgorithm: Cose.VerifyAlgorithm
	public var zkSystemRepository: ZkSystemRepository?
	public var readerName: String?
	public var qrCodePayload: String?
	public var unlockData: [String: Data]!
	public var deviceResponseBytes: Data?
	public var responseMetadata: [Data?]!
	/// Local authentication context reused for the device-key operations of the response
	var authenticationContext: ThreadSafeAuthContext

	public init(parameters: InitializeTransferData, authenticationContext: ThreadSafeAuthContext, transportFactory: (any BleTransportFactory)? = nil, wrpRegistrationValidator: WrpVpRegistrationValidator? = nil, deviceAlgorithm: Cose.VerifyAlgorithm = .es256, readerPolicy: TrustPolicy = .enforce) async throws {
		let objs = try await parameters.toInitializeTransferInfo()
		self.docs = try objs.documentObjects.mapValues { try IssuerSigned(data: $0.bytes) }
		docMetadata = parameters.docMetadata
		self.privateKeyObjects = objs.privateKeyObjects
		self.trustValidator = objs.trustValidator
		self.readerPolicy = readerPolicy
		self.wrpRegistrationValidator = wrpRegistrationValidator
		self.dauthMethod = objs.deviceAuthMethod
		self.deviceAlgorithm = deviceAlgorithm
		self.zkSystemRepository = objs.zkSystemRepository
		bleTransferMode = parameters.bleTransferMode
		self.authenticationContext = authenticationContext
		let factory = transportFactory ?? DefaultBleTransportFactory()
		bleTranport = bleTransferMode == .server ? factory.createServer() : factory.createClient()
		if bleTransferMode == .both { bleServer = factory.createServer() }
		transactionLog = TransactionLogUtils.createEmptyPresentationLog()
		bleTranport.delegate = self
		bleServer?.delegate = self
	}

	var isInErrorState: Bool { status == .error }
	// Create a new device engagement object and start the device engagement process.
	///
	/// ``qrCodePayload`` is set to QR code data corresponding to the device engagement.
	public func performDeviceEngagement(secureArea: any SecureArea, keyOptions: KeyOptions, rfus: [String]? = nil) async throws {
		if unlockData == nil { unlockData = [:] }

		guard !isInErrorState else {
			logger.info("Current status is \(status)")
			return
		}
		// Check that the class is in the right state to start the device engagement process. It will fail if the class is in any other state.
		guard status == .initialized || status == .disconnected || status == .responseSent else {
			throw MdocHelpers.makeError(code: .unexpected_error, str: "Not initialized!")
		}
		// todo: issuerNameSpaces is not mandatory according to specs, need to change
		guard docs.values.allSatisfy({ $0.issuerNameSpaces != nil }) else {
			throw MdocHelpers.makeError(code: .invalidInputDocument)
		}
		handOver = BleTransferMode.QRHandover
		deviceEngagement = DeviceEngagement(supportsCentralClientMode: bleTransferMode == .client || bleTransferMode == .both, supportsPeripheralServerMode: bleTransferMode == .server || bleTransferMode == .both, rfus: rfus)
		try await deviceEngagement!.makePrivateKey(secureArea: secureArea, keyOptions: keyOptions)
		sessionEncryption = nil
#if os(iOS)

		guard bleTranport.isAuthorized else {
			throw MdocHelpers.makeError(code: .bleNotAuthorized)
		}
		//if !bleTranport.isBlePoweredOn {
		try await withCheckedThrowingContinuation { c in
			continuationPowerOn = c
			evaluatePowerOnStatus()
		}
		//} // ensure that BLE is powered on before proceeding
		continuationPowerOn = nil
#endif
		bleTranport.startBleAdvertising()
		bleServer?.startBleAdvertising()
	}

	/// Generate device engagement QR code

	/// The holder app should present the returned code to the verifier
	/// - Returns: The image data for the QR code
	public func startQrEngagement(secureAreaName: String?, keyOptions: KeyOptions) async throws -> String {
		try await performDeviceEngagement(secureArea: SecureAreaRegistry.shared.get(name: secureAreaName), keyOptions: keyOptions)
		if bleTranport.supportsL2cap, let psm { deviceEngagement?.updatePsm(psm) }
		qrCodePayload = deviceEngagement!.getQrCodePayload()
		logger.info("Created QR code payload", metadata: ["qr.payload": "\(qrCodePayload ?? "", sensitivity: .sensitive)"])
		status = .qrEngagementReady
		return status == .qrEngagementReady ? (qrCodePayload ?? "") : ""
	}

func handleStatusChange(_ newValue: TransferStatus) async {
		guard !isInErrorState else {
			return
		}
		logger.log(level: .info, "Transfer status will change to \(newValue)")
		switch newValue {
		case .requestReceived:
			bleTranport.stopBleAdvertising()
			bleServer?.stopBleAdvertising()
			let compactDocMetadata = docMetadata.compactMapValues { $0 }
			let decodedRes = await MdocHelpers.decodeRequestAndInformUser(deviceEngagement: deviceEngagement, docs: docs, docMetadata: compactDocMetadata, trustValidator: trustValidator, requestData: readBuffer, privateKeyObjects: privateKeyObjects, dauthMethod: dauthMethod, signatureAlgorithm: deviceAlgorithm, unlockData: unlockData, readerKeyRawData: nil, handOver: handOver, authenticationContext: authenticationContext)
			switch decodedRes {
			case .success(let decoded):
				deviceRequest = decoded.deviceRequest
				TransactionLogUtils.withRequest(TransactionLogUtils.parseRequestedClaims(decoded.deviceRequest), policy: nil,
					name: decoded.userRequestInfo.defaultReaderAuthResult?.legalName ?? decoded.userRequestInfo.defaultReaderAuthResult?.certificateIssuer,
					transactionLog: &transactionLog)
				sessionEncryption = decoded.sessionEncryption
				if decoded.isValidRequest {
					do {
						try await Self.validateReaderAuthentication(deviceRequest: decoded.deviceRequest, deviceRequestBytes: decoded.userRequestInfo.deviceRequestBytes ?? Data(), sessionTranscript: decoded.sessionEncryption.sessionTranscript, trustValidator: trustValidator, readerPolicy: readerPolicy)
						request = decoded.userRequestInfo
						try await validateWrpRegistration(deviceRequest: decoded.deviceRequest, userRequestInfo: decoded.userRequestInfo)
					} catch {
						didFinishedWithError(error)
						return
					}
					continuationRequest?.resume(returning: decoded.userRequestInfo)
					continuationRequest = nil
				} else {
					await userSelected(false, nil, nil)
					let userInfo = [NSLocalizedDescriptionKey: PresentationSession.notAvailableStr]
					didFinishedWithError(NSError(domain: "\(MdocGattServer.self)", code: 0, userInfo: userInfo))
				}
			case .failure(let err):
				didFinishedWithError(err)
				return
			}
		case .connected: break
		case .disconnected where status != .disconnected:
			stop()
		case .poweredOn: break
		case .qrEngagementReady:
			break
		case .disconnected:
			continuationDisconnect?.resume(returning: ())
			continuationDisconnect = nil
		default: break
		}
	}

	/// Enforce reader authentication when present unless the reader policy is `.warning`.
	/// Check every DocRequest rather than the docType-keyed summary, which can overwrite
	/// results for duplicate document types.
	static func validateReaderAuthentication(deviceRequest: DeviceRequest, deviceRequestBytes: Data, sessionTranscript: SessionTranscript, trustValidator: any CertificateTrustValidator, readerPolicy: TrustPolicy = .enforce) async throws {
		guard readerPolicy == .enforce else { return }
		// Check the original map: the model drops malformed readerAuthAll values.
		guard let cbor = try CBOR.decode(deviceRequestBytes.bytes), case let .map(rawRequest) = cbor else {
			throw WalletError(description: "Invalid BLE request", code: .notSecuredRequest)
		}
		guard rawRequest["readerAuthAll"] == nil else {
			throw WalletError(description: "Unsupported readerAuthAll authentication", code: .notSecuredRequest)
		}
		let authentication = MdocReaderAuthentication(transcript: sessionTranscript)
		for docRequest in deviceRequest.docRequests {
			guard let readerAuth = docRequest.readerAuthRawCBOR else { continue }
			guard let itemsRequest = docRequest.itemsRequestRawData else {
				throw WalletError(description: "Missing authenticated reader request", code: .notSecuredRequest)
			}
			let (validated, reason) = try await authentication.validateReaderAuth(readerAuthCBOR: readerAuth, readerAuthX5c: docRequest.readerCertificates, itemsRequestRawData: itemsRequest, trustValidator: trustValidator)
			guard validated else {
				throw WalletError(description: reason ?? "Reader authentication failed", code: .notSecuredRequest)
			}
		}
	}

	/// Validate the relying party registration certificate (WRPRC) carried in the BLE device request.
	///
	/// According to ETSI TS 119 472-2 (clause 5.3.2), the WRPRC is repeated in the `requestInfo` member
	/// of each `ItemsRequest`, under the "euWrprc" label. On success ``relyingPartyRegistration`` and
	/// ``wrpWarnings`` are set; they are surfaced to the UI by the `PresentationSession` caller.
	/// - Throws: `WalletError` when the certificate is invalid and the trust policy is set to enforce
	func validateWrpRegistration(deviceRequest: DeviceRequest, userRequestInfo: UserRequestInfo) async throws {
		guard let wrpRegistrationValidator else { return }
		#if openid4vp
		let dcql = try OpenId4VpUtils.makeDcql(itemsRequested: userRequestInfo.itemsRequested)
		await wrpRegistrationValidator.set(dcqlQueryable: makeDcqlQueryable())
		// The relying party access certificate is the reader authentication leaf certificate
		let wrpac = Self.validatedAccessCertificate(from: userRequestInfo.defaultReaderAuthResult)
		guard let authorization = await wrpRegistrationValidator.validateDeviceRequestCertificate(wrpac: wrpac, deviceRequest: deviceRequest, dcql: dcql) else {
			logger.info("No relying party registration certificate present in the device request")
			return
		}
		switch authorization {
		case .granted(let warnings):
			let typedWarnings = await wrpRegistrationValidator.wrpVpWarnings
			wrpVerifierWarnings = typedWarnings
			wrpVerifierPolicy = await wrpRegistrationValidator.wrpVpRegistrationPolicy
			if !warnings.isEmpty {
				logger.warning("WRP registration policy warnings", metadata: wrpWarningMetadata(
					typedWarnings, code: { $0.reason.logCode }, details: String(describing: warnings.mapValues { $0.map(\.violation) })
				))
			}
		case .notGranted(let error):
			throw WalletError(description: "WRP registration certificate validation failed: \(error.violation)", code: .invalidWrprc)
		}
		#else
		let wrpac = Self.validatedAccessCertificate(from: userRequestInfo.defaultReaderAuthResult)
		guard try await wrpRegistrationValidator.validateDeviceRequestCertificate(wrpac: wrpac, deviceRequest: deviceRequest,
			itemsRequested: userRequestInfo.itemsRequested, documents: Array(docs.values)) else {
			logger.info("No relying party registration certificate present in the device request")
			return
		}
		wrpVerifierWarnings = await wrpRegistrationValidator.wrpVpWarnings
		wrpVerifierPolicy = await wrpRegistrationValidator.wrpVpRegistrationPolicy
		if let wrpVerifierWarnings, !wrpVerifierWarnings.isEmpty {
			logger.warning("WRP registration policy warnings", metadata: wrpWarningMetadata(
				wrpVerifierWarnings, code: { $0.reason.logCode }, details: String(describing: wrpVerifierWarnings.mapValues { $0.map(\.message) })
			))
		}
		#endif
	}

	static func validatedAccessCertificate(from result: ReaderAuthenticationResult?) -> Certificate? {
		guard let result, result.isValidated, let der = result.certificateChain?.first else { return nil }
		return try? Certificate(derEncoded: der.bytes)
	}

	#if openid4vp
	/// Make a DCQL queryable from the wallet documents of this session, used to resolve the request scope against the registration policy
	func makeDcqlQueryable() -> DefaultDcqlQueryable {
		let idsToDocTypes = docs.mapValues { $0.issuerAuth.mso.docType }
		let formatsRequested = Dictionary(idsToDocTypes.values.map { ($0, DocDataFormat.cbor) }, uniquingKeysWith: { first, _ in first })
		let credentialMap = OpenId4VpUtils.makeCredentialMap(idsToDocTypes: idsToDocTypes, formatsRequested: formatsRequested)
		var claimPaths = [Document.ID: [ClaimPath]]()
		var claimValues = [Document.ID: [ClaimPath: [DCQLClaimValue]]]()
		OpenId4VpUtils.makeCborClaimData(from: docs, claimPaths: &claimPaths, claimValues: &claimValues)
		return DefaultDcqlQueryable(credentials: credentialMap, claimPaths: claimPaths, claimValues: claimValues)
	}
	#endif

	public func stop() {
		bleTranport.stop()
		bleServer?.stop()
		sessionEncryption = nil
		qrCodePayload = nil
		if let pk = deviceEngagement?.privateKey {
			Task { @MainActor in
				try? await pk.secureArea.deleteKeyBatch(id: pk.privateKeyId, startIndex: 0, batchSize: 1)
				deviceEngagement?.privateKey = nil
			}
		}
		if status == .error {
			status = .initializing
		}
	}

	public func userSelected(_ b: Bool, _ items: RequestItems?, _ deviceNameSpaces: RequestDeviceNameSpaces? = nil) async {
		status = .userSelected
		responsePreparationError = nil
		documentIds = []
		zkpDocumentIds = []
		preparedClaims = []
		responseIncludesAllSelectedClaims = false
		let resError = await MdocHelpers.getSessionDataToSend(sessionEncryption: sessionEncryption, status: .error, docToSend: DeviceResponse(status: 0))
		var bytesToSend = try! resError.get()
		deviceResponseBytes = bytesToSend.1
		var errorToSend: Error?
		defer {
			responsePreparationError = Task.isCancelled ? CancellationError() : errorToSend
			if !Task.isCancelled {
				logger.info("Prepare \(bytesToSend.0.count) bytes to send")
				bleTranport.sendData(bytesToSend.0)
			}
		}
		if !b {
			errorToSend = MdocHelpers.makeError(code: .userRejected)
			return
		}
		if let items {
			do {
				guard let deviceRequest, let sessionEncryption, let deviceRequestBytes = request?.deviceRequestBytes else {
					throw WalletError(description: "No validated BLE request", code: .notSecuredRequest)
				}
				try await Self.validateReaderAuthentication(deviceRequest: deviceRequest, deviceRequestBytes: deviceRequestBytes, sessionTranscript: sessionEncryption.sessionTranscript, trustValidator: trustValidator, readerPolicy: readerPolicy)
				let docTypeReq = deviceRequest.docRequests.first?.itemsRequest.docType ?? ""
				let compactDocMetadata = docMetadata.compactMapValues { $0 }
				let eReaderKey = sessionEncryption.sessionKeys.publicKey
				guard let (drToSend, validItems, errorItems, resMetadata, resDocIds, resZkpDocIds) = try await MdocHelpers.getDeviceResponseToSend(
					deviceRequest: deviceRequest,
					issuerSigned: docs,
					docMetadata: compactDocMetadata,
					selectedItems: items,
					sessionEncryption: sessionEncryption,
					eReaderKey: eReaderKey,
					privateKeyObjects: privateKeyObjects,
					dauthMethod: dauthMethod,
					signatureAlgorithm: deviceAlgorithm,
					unlockData: unlockData,
					zkSystemRepository: zkSystemRepository,
					deviceNameSpacesRequested: deviceNameSpaces,
					authenticationContext: authenticationContext) else {
					errorToSend = MdocHelpers.getErrorNoDocuments(docTypeReq)
					return
				}
				guard !drToSend.documents.isNilOrEmpty || !drToSend.zkDocuments.isNilOrEmpty else {
					errorToSend = MdocHelpers.getErrorNoDocuments(docTypeReq)
					return
				}
				let dataRes = await MdocHelpers.getSessionDataToSend(sessionEncryption: sessionEncryption, status: .requestReceived, docToSend: drToSend)
				switch dataRes {
				case .success(let bytes):
					bytesToSend = bytes
					deviceResponseBytes = bytes.1
					responseMetadata = resMetadata
					documentIds = resDocIds
					zkpDocumentIds = resZkpDocIds
					preparedClaims = TransactionLogUtils.parseCborClaims(validItems)
					responseIncludesAllSelectedClaims = !errorItems.values.contains { $0.values.contains { !$0.isEmpty } }
				case .failure(let err):
					errorToSend = err
					return
				}
			} catch {
				errorToSend = error
			}
			if let errorToSend {
				logger.error("Error sending data", metadata: ["error": "\(String(describing: errorToSend), sensitivity: .sensitive)"])
			}
		}
	}

	///  Receive request via BLE
	///
	/// - Returns: The requested items.
	public func receiveRequest() async throws -> [UserRequestInfo] {
		do {
			let userRequestInfo = try await withCheckedThrowingContinuation { c in
				continuationRequest = c
			}
			// The user authenticates before the wallet shows the request.
			try await unlockKeys(docTypes: Set(userRequestInfo.itemsRequested.keys))
			TransactionLogUtils.withRequest(deviceRequest.map { TransactionLogUtils.parseRequestedClaims($0) } ?? TransactionLogUtils.parseCborClaims(userRequestInfo.itemsRequested), policy: wrpVerifierPolicy,
				name: userRequestInfo.defaultReaderAuthResult?.legalName ?? userRequestInfo.defaultReaderAuthResult?.certificateIssuer,
				transactionLog: &transactionLog)
			await persistTransactionLog()
			return [userRequestInfo]
		} catch {
			TransactionLogUtils.withResult(.notCompleted, reason: error.localizedDescription, transactionLog: &transactionLog)
			await persistTransactionLog()
			throw error
		}
	}

	public func unlockKey(id: String) async throws -> Data? {
		if let dpo = privateKeyObjects[id] {
			return try await dpo.secureArea.unlockKey(id: id)
		}
		return nil
	}

	/// Unlock the keys of the documents that have one of the given document types. Each request unlocks the keys again.
	func unlockKeys(docTypes: Set<String>) async throws {
		let ids = docs.filter { docTypes.contains($0.value.issuerAuth.mso.docType) }.keys
		unlockData = [:]
		unlockData = try await privateKeyObjects.unlockKeys(ids: ids)
	}
	/// Send response via BLE
	///
	/// - Parameters:
	///   - userAccepted: True if user accepted to send the response
	///   - itemsToSend: The selected items to send organized in document types and namespaces
	///   - deviceNameSpacesToSend: Optional device-signed namespaces to include in the response
	///   - onSuccess: Callback invoked on successful response with an optional redirect URL
	public func sendResponse(userAccepted: Bool, itemsToSend: RequestItems, deviceNameSpacesToSend: RequestDeviceNameSpaces? = nil, authenticationContext: ThreadSafeAuthContext, onSuccess: (@Sendable (URL?) -> Void)?) async throws  {
		do {
			self.authenticationContext = authenticationContext
			try Task.checkCancellation()
			await userSelected(userAccepted, itemsToSend, deviceNameSpacesToSend)
			if let error = responsePreparationError { throw error }
			let sentIds = Set(documentIds + (zkpDocumentIds ?? []))
			let selectedIds = Set(itemsToSend.keys)
			let completed = userAccepted && !sentIds.isEmpty && sentIds == selectedIds && responseIncludesAllSelectedClaims
			TransactionLogUtils.withResult(completed ? .completed : .notCompleted,
				reason: completed ? nil : "Not all selected credentials were sent", presented: preparedClaims, transactionLog: &transactionLog)
			await persistTransactionLog()
			if completed { onSuccess?(nil) }
		} catch {
			TransactionLogUtils.withResult(.notCompleted, reason: error.localizedDescription, transactionLog: &transactionLog)
			await persistTransactionLog()
			throw error
		}
	}

	public func waitForDisconnect() async throws {
		if status == .disconnected { return }
		try await withCheckedThrowingContinuation { c in
			continuationDisconnect = c
		}
	}
}

/// handle events from underlying BLE service
extension BlePresentationService: MdocOfflineDelegate {
	/// BLE transfer changed status
	/// - Parameter newStatus: New status
	public func didChangeStatus(_ newStatus: MdocDataTransfer18013.TransferStatus) {
		Task { @MainActor in
			status = if let st = TransferStatus(rawValue: newStatus.rawValue) { st } else { .error }
			await handleStatusChange(status)
		}
		logger.info("Ble changed status to \(status)")
	}
	/// Transfer finished with error
	/// - Parameter error: The error description
	public func didFinishedWithError(_ error: Error) {
		logger.info("BLE finished with error", metadata: ["error": "\(String(describing: error), sensitivity: .sensitive)"])
		continuationRequest?.resume(throwing: error); continuationRequest = nil
		continuationDisconnect?.resume(throwing: error); continuationDisconnect = nil
	}

	func evaluatePowerOnStatus() {
		if (bleTransferMode == .server && isPeripheralManagerPoweredOn) || (bleTransferMode == .client && isCentralManagerPoweredOn) || (bleTransferMode == .both && isPeripheralManagerPoweredOn && isCentralManagerPoweredOn) {
			continuationPowerOn?.resume(returning: ())
			continuationPowerOn = nil
		}
}

public func didPoweredOn(isPeripheralManager: Bool) {
		logger.info("Ble powered on, isPeripheralManager: \(isPeripheralManager)")
		if isPeripheralManager {
			isPeripheralManagerPoweredOn = true
		} else {
			isCentralManagerPoweredOn = true
		}
		evaluatePowerOnStatus()
	}

	/// BLE device connected
	/// - Parameters:
	///  - isPeripheral: True if the device connected is a peripheral
	/// - deviceName: The name of the connected device if available
	public func didConnected(isPeripheral: Bool, deviceName: String?) {
		logger.info("BLE device connected, isPeripheral: \(isPeripheral)", metadata: ["device.name": "\(deviceName ?? "unknown", sensitivity: .sensitive)"])
		if isPeripheral { bleServer = nil }
		else if bleTransferMode == .both { bleTranport = bleServer! }
	}

	/// Received request handler
	/// - Parameters:
	///   - request: Request information
	///   - handleSelected: Callback function to call after user selection of items to send
	public func didReceiveRequest(_ data: Data) {
		logger.info("Ble received request data of length: \(data.count)")
		readBuffer = data
	}

	/// - Parameters:
	///   - request: Request information
	///   - handleSelected: Callback function to call after user selection of items to send
	public func didPublishedPsmChannel(psm: UInt16?) {
		if let psm { logger.info("Ble published PSM channel: \(psm)") }
		self.psm = psm
	}

}
