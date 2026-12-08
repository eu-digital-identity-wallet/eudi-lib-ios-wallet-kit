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
import AuthenticationServices
import Foundation

#if canImport(UIKit)
	import UIKit
#endif

/// Handler responsible for presenting the web authorization flow during the OpenID4VCI issuance process.
public protocol AuthorizationFlowHandler: Sendable {
	/// Present `authorizationURL` to the user, run the authorization flow, and return the captured final URI the user
	/// was redirected to.
	/// - Parameters:
	///   - authorizationURL: The endpoint URL where the authorization flow starts from.
	///   - redirectURI: The final URI the user is expected to be redirected to when the flow completes.
	/// - Returns: The final URL that either contains the base redirect URI and the authorization parameters appended to
	///   it, or a presentation request in case of dynamic issuance.
	/// - Throws: Any error thrown here fails the issuance and is propagated to the caller unchanged. The default
	///   implementation throws a ``WalletError`` with code `.userCancelledLogin` if the user cancels the flow.
	func authorize(authorizationURL: URL, redirectURI: URL) async throws -> URL
}

@MainActor
protocol WebAuthenticationSession {
	func start() -> Bool
	func cancel()
}

extension ASWebAuthenticationSession: WebAuthenticationSession {}

/// Default ``AuthorizationFlowHandler`` that presents the authorization URL in an `ASWebAuthenticationSession`.
@MainActor
final class ASWebAuthenticationSessionFlowHandler: AuthorizationFlowHandler {
	typealias SessionFactory = @MainActor (URL, String, PresentationContext, @escaping @Sendable (URL?, Error?) -> Void) -> any WebAuthenticationSession

	private struct ActiveAuthorization {
		let id: UUID
		let session: any WebAuthenticationSession
		let continuation: CheckedContinuation<URL, Error>
	}

	// Issuers may use different handler instances, but the app presents one authorization browser at a time.
	private static var activeAuthorization: ActiveAuthorization?
	private static let presentationContext = PresentationContext()
	private let makeSession: SessionFactory

	nonisolated init(makeSession: @escaping SessionFactory = { url, scheme, context, completion in
		let session = ASWebAuthenticationSession(url: url, callbackURLScheme: scheme, completionHandler: completion)
		session.presentationContextProvider = context
		return session
	}) {
		self.makeSession = makeSession
	}

	public func authorize(authorizationURL: URL, redirectURI: URL) async throws -> URL {
		try Task.checkCancellation()
		guard let callbackScheme = redirectURI.scheme else {
			throw WalletError(description: "Authorization redirect URI does not include a scheme", code: .authorizationFailed)
		}
		#if os(iOS)
			if let scene = UIApplication.shared.connectedScenes.first {
				let activateState = scene.activationState
				if activateState != .foregroundActive { try await Task.sleep(nanoseconds: 1_000_000_000) }
			}
		#endif
		let id = UUID()
		let redirect: URL = try await withTaskCancellationHandler {
			try Task.checkCancellation()
			return try await withCheckedThrowingContinuation { continuation in
				if let active = Self.activeAuthorization {
					Self.cancelAuthorization(id: active.id)
				}
				let session = makeSession(authorizationURL, callbackScheme, Self.presentationContext) { url, error in
					Task { @MainActor in
						guard let authorization = Self.takeAuthorization(id: id) else { return }
						if let error {
							authorization.continuation.resume(throwing: WalletError.authRequestFailed(error: error))
						} else if let url {
							authorization.continuation.resume(returning: url)
						} else {
							authorization.continuation.resume(throwing: WalletError(
								description: "Authorization response does not include a url",
								code: .authorizationFailed
							))
						}
					}
				}
				Self.activeAuthorization = ActiveAuthorization(id: id, session: session, continuation: continuation)
				if !session.start() {
					Self.takeAuthorization(id: id)?.continuation.resume(throwing: WalletError(
						description: "Unable to start web authentication session",
						code: .authorizationFailed
					))
				}
			}
		} onCancel: {
			Task { @MainActor in Self.cancelAuthorization(id: id) }
		}
		try Task.checkCancellation()
		return redirect
	}

	private static func cancelAuthorization(id: UUID) {
		guard let authorization = takeAuthorization(id: id) else { return }
		authorization.session.cancel()
		authorization.continuation.resume(throwing: CancellationError())
	}

	private static func takeAuthorization(id: UUID) -> ActiveAuthorization? {
		guard let authorization = activeAuthorization, authorization.id == id else { return nil }
		activeAuthorization = nil
		return authorization
	}

	final class PresentationContext: NSObject, ASWebAuthenticationPresentationContextProviding {
		func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
			ASPresentationAnchor()
		}
	}
}

extension WalletError {
	public static func authRequestFailed(error: Error) -> WalletError {
		if let wae = error as? ASWebAuthenticationSessionError {
			if wae.code == .canceledLogin { return WalletError(description: "The login has been cancelled.", localizationKey: "login_cancelled", code: .userCancelledLogin, innerError: wae)  }
			else if wae.code == .presentationContextNotProvided { return WalletError(description: "Web authentication presentation context not provided.", code: .authorizationFailed, innerError: wae) }
			else if wae.code == .presentationContextInvalid { return WalletError(description: "Web authentication presentation context invalid.", code: .authorizationFailed, innerError: wae) }
			else { return WalletError(description: wae.localizedDescription, code: .authorizationFailed, innerError: wae) }
		}
		return WalletError(description:"Authorization request failed: \(error.localizedDescription)", code: .authorizationFailed, innerError: error)

	}
}
#endif
