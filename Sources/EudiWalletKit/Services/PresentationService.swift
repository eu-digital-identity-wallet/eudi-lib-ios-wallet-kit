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
import MdocDataModel18013
import MdocDataTransfer18013
import struct WalletStorage.Document

/// [Doc Types to [Namespace to Items]] dictionary
public typealias RequestItems = MdocDataTransfer18013.RequestItems

/// Presentation service abstract protocol

public protocol PresentationService: Sendable {
	/// Status of the data transfer
	//var status: TransferStatus { get }
	/// instance of a presentation ``FlowType``
	var flow: FlowType { get }
	/// Generate a QR code to be shown to verifier (optional)
	func startQrEngagement(secureAreaName: String?, keyOptions: KeyOptions) async throws -> String
	/// Receive request.
	func receiveRequest() async throws -> [UserRequestInfo]

	var transactionLog: TransactionEntry { get set }
	var transactionLogger: (any TransactionLogger)? { get set }

	var zkpDocumentIds: [Document.ID]? { get }
	/// The verifier (relying party) registration policy decoded from the WRPRC carried in the request, if any
	var wrpVerifierPolicy: WrpRegistrationPolicy?  { get }
	/// Warnings produced during WRPRC validation, keyed by credential query identifier; the empty key holds request-wide warnings
	var wrpVerifierWarnings: [String: [PresentationPolicyViolation]]? { get }
	/// Send response to verifier
	/// - Parameters:
	///   - userAccepted: True if user accepted to send the response
	///   - itemsToSend: The selected items to send organized in document types and namespaces (see ``RequestItems``)
	///   - deviceNameSpacesToSend: Optional device-signed namespaces to include in the response
	///   - authenticationContext: Local authentication context reused for the device-key operations (signature / key-agreement)
	///   - onSuccess: Callback invoked on successful response with an optional redirect URL
	func sendResponse(userAccepted: Bool, itemsToSend: RequestItems, deviceNameSpacesToSend: RequestDeviceNameSpaces?, authenticationContext: ThreadSafeAuthContext, onSuccess: ( @Sendable (URL?) -> Void)?) async throws

	/// wait for disconnect
	func waitForDisconnect() async throws
}

public protocol NetworkingProtocol: Sendable {
	func data(from url: URL) async throws -> (Data, URLResponse)
	func data(for request: URLRequest) async throws -> (Data, URLResponse)
}

extension URLSession: NetworkingProtocol {}


extension [String: CoseKeyPrivate] {
	/// Unlock one key of each given document. Each secure area gets one call for all its keys.
	func unlockKeys(ids: some Sequence<String>) async throws -> [String: Data] {
		var areas = [ObjectIdentifier: (area: any SecureArea, keyIndexes: [String: Int])]()
		for id in Set(ids) {
			guard let key = self[id] else { continue }
			areas[ObjectIdentifier(key.secureArea), default: (key.secureArea, [:])].keyIndexes[id] = key.index
		}
		var unlockData = [String: Data]()
		for (area, keyIndexes) in areas.values.sorted(by: { ($0.keyIndexes.keys.min() ?? "") < ($1.keyIndexes.keys.min() ?? "") }) {
			unlockData.merge(try await area.unlockKeys(keyIndexes: keyIndexes)) { $1 }
		}
		return unlockData
	}
}

extension PresentationService {
	func persistTransactionLog() async {
		do { try await transactionLogger?.log(transaction: transactionLog) }
		catch { logger.error("Failed to log transaction", metadata: ["error": "\(String(describing: error), sensitivity: .sensitive)"]) }
	}
}
