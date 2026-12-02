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

import Logging

/// Rechecks output thresholds so changes to unified logging also affect existing loggers.
struct DynamicMultiplexLogHandler: LogHandler {
	var handlers: [any LogHandler]

	var logLevel: Logger.Level {
		get { handlers.reduce(.critical) { min($0, $1.logLevel) } }
		set {
			for index in handlers.indices { handlers[index].logLevel = newValue }
		}
	}

	var metadata: Logger.Metadata {
		get {
			handlers.reduce(into: [:]) { metadata, handler in
				metadata.merge(handler.metadata, uniquingKeysWith: { first, _ in first })
			}
		}
		set {
			for index in handlers.indices { handlers[index].metadata = newValue }
		}
	}

	var metadataProvider: Logger.MetadataProvider? {
		get {
			let providers = handlers.compactMap(\.metadataProvider)
			return providers.isEmpty ? nil : .multiplex(providers)
		}
		set {
			for index in handlers.indices { handlers[index].metadataProvider = newValue }
		}
	}

	subscript(metadataKey key: String) -> Logger.Metadata.Value? {
		get {
			for handler in handlers {
				if let value = handler[metadataKey: key] { return value }
			}
			return nil
		}
		set {
			for index in handlers.indices { handlers[index][metadataKey: key] = newValue }
		}
	}

	func log(event: LogEvent) {
		for handler in handlers where handler.logLevel <= event.level {
			handler.log(event: event)
		}
	}
}
