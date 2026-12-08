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
#if canImport(os)
import OSLogHandler
#endif

enum WalletLogHandlerFactory {
	static func make(
		label: String, osLogSubsystem: String?, includeStandardOutput: Bool, fileHandler: FileLogHandler? = nil,
		makeOSLogHandler: (String, String) -> (any LogHandler)? = { subsystem, category in
			#if canImport(os)
			OSLogHandler(subsystem: subsystem, category: category)
			#else
			nil
			#endif
		}
	) -> any LogHandler {
		var handlers: [any LogHandler] = []
		if includeStandardOutput { handlers.append(StreamLogHandler.standardOutput(label: label)) }
		if let fileHandler { handlers.append(fileHandler) }
		if let osLogSubsystem, var osLogHandler = makeOSLogHandler(osLogSubsystem, label) {
			if handlers.isEmpty { return osLogHandler }
			// The multiplexer caches its minimum level. Let OSLog filter its own events.
			osLogHandler.logLevel = .trace
			handlers.append(osLogHandler)
		}
		switch handlers.count {
		case 0: return SwiftLogNoOpLogHandler()
		case 1: return handlers[0]
		default: return MultiplexLogHandler(handlers)
		}
	}
}
