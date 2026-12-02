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

#if canImport(os)
import Logging
import OSLogHandler
import SensitivityAttribute

struct WalletOSLogHandler: LogHandler {
	private var handler: OSLogHandler

	init(subsystem: String, category: String) {
		handler = OSLogHandler(subsystem: subsystem, category: category)
	}

	var logLevel: Logger.Level {
		get { handler.logLevel }
		set { handler.logLevel = newValue }
	}

	var metadata: Logger.Metadata {
		get { handler.metadata }
		set { handler.metadata = newValue }
	}

	var metadataProvider: Logger.MetadataProvider? {
		get { handler.metadataProvider }
		set { handler.metadataProvider = newValue }
	}

	subscript(metadataKey key: String) -> Logger.Metadata.Value? {
		get { handler[metadataKey: key] }
		set { handler[metadataKey: key] = newValue }
	}

	func log(event: LogEvent) {
		// Wallet messages can contain credential and protocol details. Apple's backend
		// publishes message text and keeps sensitive metadata private.
		var event = event
		var metadata = event.metadata ?? [:]
		metadata["wallet.message"] = "\(event.message.description, sensitivity: .sensitive)"
		event.metadata = metadata
		event.message = "\(event.file):\(event.line)"
		handler.log(event: event)
	}
}
#endif
