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

import Testing
@testable import EudiWalletKit

@Suite("Registration serialization")
struct RegistrationGateTests {
    private actor Store {
        var ids: Set<Int> = []
        var active = 0
        var peak = 0

        func apply(_ requested: Set<Int>) async {
            active += 1
            peak = max(peak, active)
            defer { active -= 1 }

            let snapshot = ids
            await Task.yield()
            ids.subtract(snapshot.subtracting(requested))
            await Task.yield()
            ids.formUnion(requested.subtracting(snapshot))
        }
    }

    @Test("Concurrent complete lists and removals never share a store snapshot")
    func concurrentUpdates() async throws {
        let gate = RegistrationGate()
        let store = Store()
        try await withThrowingTaskGroup(of: Void.self) { group in
            for id in 0..<100 {
                group.addTask {
                    try await gate.run {
                        await store.apply(id.isMultiple(of: 3) ? [] : [id])
                    }
                }
            }
            try await group.waitForAll()
        }
        #expect(await store.peak == 1)
        #expect(await store.ids.count <= 1)
    }

    @Test("A failed update releases the gate")
    func failure() async throws {
        struct StoreError: Error {}
        let gate = RegistrationGate()
        await #expect(throws: StoreError.self) {
            try await gate.run { throw StoreError() }
        }
        try await gate.run {}
    }
}
