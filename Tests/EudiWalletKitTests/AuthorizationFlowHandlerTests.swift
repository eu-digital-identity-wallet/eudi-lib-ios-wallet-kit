#if openid4vci
import Foundation
import Testing
@testable import EudiWalletKit

@MainActor
@Suite("Web authorization lifecycle", .serialized)
struct AuthorizationFlowHandlerTests {
    private let authorizationURL = URL(string: "https://issuer.example/authorize")!
    private let redirectURI = URL(string: "eudi-openid4ci://authorize")!

    @Test("An already cancelled task does not start a browser")
    func cancelledBeforeStart() async {
        let session = Session()
        let handler = makeHandler(for: session)
        session.redirectOnStart = redirectURI

        await #expect(throws: CancellationError.self) {
            try await Task {
                withUnsafeCurrentTask { $0?.cancel() }
                return try await handler.authorize(authorizationURL: authorizationURL, redirectURI: redirectURI)
            }.value
        }
        #expect(session.startCount == 0)
    }

    @Test("Cancelling the issuance task dismisses the active browser")
    func cancelsActiveSession() async {
        let session = Session()
        let handler = makeHandler(for: session)
        let task = Task {
            try await handler.authorize(authorizationURL: authorizationURL, redirectURI: redirectURI)
        }

        await session.waitForStart()
        task.cancel()

        await #expect(throws: CancellationError.self) { try await task.value }
        #expect(session.cancelCount == 1)
    }

    @Test("A new authorization replaces the previous browser across handlers")
    func replacesActiveSession() async throws {
        let first = Session()
        let second = Session()
        let firstHandler = makeHandler(for: first)
        let secondHandler = makeHandler(for: second)
        let firstTask = Task {
            try await firstHandler.authorize(authorizationURL: authorizationURL, redirectURI: redirectURI)
        }
        await first.waitForStart()

        let secondTask = Task {
            try await secondHandler.authorize(authorizationURL: authorizationURL, redirectURI: redirectURI)
        }
        await second.waitForStart()

        #expect(first.cancelCount == 1)
        first.complete(with: redirectURI.appending(queryItems: [URLQueryItem(name: "code", value: "old")]))
        let secondRedirect = redirectURI.appending(queryItems: [URLQueryItem(name: "code", value: "new")])
        second.complete(with: secondRedirect)

        await #expect(throws: CancellationError.self) { try await firstTask.value }
        #expect(try await secondTask.value == secondRedirect)
        #expect(second.cancelCount == 0)
    }

    @Test("A browser that fails to start fails authorization immediately")
    func failsWhenBrowserCannotStart() async {
        let session = Session()
        session.canStart = false
        let handler = makeHandler(for: session)

        await #expect {
            try await handler.authorize(authorizationURL: authorizationURL, redirectURI: redirectURI)
        } throws: { error in
            (error as? WalletError)?.code == .authorizationFailed
        }
        #expect(session.startCount == 1)
    }

    private func makeHandler(for session: Session) -> ASWebAuthenticationSessionFlowHandler {
        ASWebAuthenticationSessionFlowHandler { _, _, _, completion in
            session.completion = completion
            return session
        }
    }

    private final class Session: WebAuthenticationSession {
        private let startEvents = AsyncStream<Void>.makeStream()
        var completion: (@Sendable (URL?, Error?) -> Void)?
        var redirectOnStart: URL?
        var canStart = true
        private(set) var startCount = 0
        private(set) var cancelCount = 0

        func start() -> Bool {
            startCount += 1
            startEvents.continuation.yield(())
            if let redirectOnStart { complete(with: redirectOnStart) }
            return canStart
        }

        func cancel() {
            cancelCount += 1
        }

        func waitForStart() async {
            var events = startEvents.stream.makeAsyncIterator()
            _ = await events.next()
        }

        func complete(with url: URL) {
            completion?(url, nil)
        }
    }
}
#endif
