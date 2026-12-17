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

/// Keeps one registration operation in flight even when the actor is reentrant at an await.
actor RegistrationGate {
    private var busy = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func run(_ operation: @Sendable () async throws -> Void) async throws {
        if busy {
            await withCheckedContinuation { waiters.append($0) }
        } else {
            busy = true
        }

        defer {
            if waiters.isEmpty {
                busy = false
            } else {
                // Hand off ownership directly so a new caller cannot jump the queue.
                waiters.removeFirst().resume()
            }
        }
        try Task.checkCancellation()
        try await operation()
    }
}
