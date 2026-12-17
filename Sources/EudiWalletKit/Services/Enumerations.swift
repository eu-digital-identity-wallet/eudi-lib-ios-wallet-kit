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

//  TransferStatus.swift

import Foundation
import MdocDataModel18013
import eudi_lib_sdjwt_swift
import WalletStorage

/// Data exchange flow type
public enum FlowType: Codable, Hashable, Sendable {
	case ble
	#if openid4vp
	case openid4vp(qrCode: Data)
	#endif
	case other
	/// True if proximity flow type (currently ``ble``)
	public var isProximity: Bool { switch self { case .ble: true; default: false } }
	#if openid4vp
	public var qrCode: Data? { if case let .openid4vp(qrCode) = self { qrCode} else { nil} }
	#endif
}

extension SignedSDJWT: @retroactive @unchecked Sendable {}

public enum DocTypedData: Sendable {
	case msoMdoc(IssuerSigned)
	case sdJwt(SignedSDJWT)
}

#if openid4vci
public enum PopUsage: String, Sendable {
	case dpop = "DPoP"
	case clientAttestation = "Client Attestation"
}
#endif
