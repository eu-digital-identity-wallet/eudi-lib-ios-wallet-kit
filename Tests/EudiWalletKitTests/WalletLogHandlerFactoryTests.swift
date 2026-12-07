import Foundation
import Logging
import OSLogHandler
import Testing
import struct os.OSAllocatedUnfairLock
@testable import EudiWalletKit

struct WalletLogHandlerFactoryTests {
	@Test func nilSubsystemUsesOnlyTheDefaultOutputs() {
		let noOutput = WalletLogHandlerFactory.make(
			label: "wallet", osLogSubsystem: nil, includeStandardOutput: false,
			makeOSLogHandler: { _, _ in
				Issue.record("An unset subsystem must not create an OSLog handler")
				return nil
			}
		)
		let debugOutput = WalletLogHandlerFactory.make(label: "wallet", osLogSubsystem: nil, includeStandardOutput: true)

		#expect(noOutput is SwiftLogNoOpLogHandler)
		#expect(debugOutput is StreamLogHandler)
	}

	@Test func osLogOnlyReturnsTheHandlerWithTheLoggerLabelAsCategory() {
		let handler = WalletLogHandlerFactory.make(
			label: "OpenId4VCI", osLogSubsystem: "AppWalletUI", includeStandardOutput: false,
			makeOSLogHandler: { subsystem, category in
				#expect(subsystem == "AppWalletUI")
				#expect(category == "OpenId4VCI")
				return RecordingLogHandler()
			}
		)
		let platformHandler = WalletLogHandlerFactory.make(label: "OpenId4VCI", osLogSubsystem: "AppWalletUI", includeStandardOutput: false)

		#expect(handler is RecordingLogHandler)
		#expect(handler.logLevel == .warning)
		#expect(platformHandler is OSLogHandler)
	}

	@Test func osLogPlusFileForwardsVerboseEventsAndPreservesFileFiltering() throws {
		let url = FileManager.default.temporaryDirectory.appendingPathComponent("wallet-log-\(UUID().uuidString).log")
		defer { try? FileManager.default.removeItem(at: url) }
		var fileHandler = try FileLogHandler(label: "wallet", localFile: url)
		fileHandler.logLevel = .warning
		let osLogHandler = RecordingLogHandler()
		let handler = WalletLogHandlerFactory.make(
			label: "wallet", osLogSubsystem: "AppWalletUI", includeStandardOutput: false,
			fileHandler: fileHandler, makeOSLogHandler: { _, _ in osLogHandler }
		)
		let logger = Logger(label: "wallet") { _ in handler }

		#expect(handler is MultiplexLogHandler)
		#expect(logger.logLevel == .trace)
		logger.trace("OSLog only")
		logger.warning("both outputs")

		#expect(osLogHandler.messages.withLock { $0 } == ["OSLog only", "both outputs"])
		let output = try String(contentsOf: url, encoding: .utf8)
		#expect(!output.contains("OSLog only"))
		#expect(output.contains("both outputs"))
	}
}

private struct RecordingLogHandler: LogHandler {
	let messages = OSAllocatedUnfairLock(initialState: [String]())
	var logLevel: Logger.Level = .warning
	var metadata: Logger.Metadata = [:]
	var metadataProvider: Logger.MetadataProvider?

	subscript(metadataKey key: String) -> Logger.Metadata.Value? {
		get { metadata[key] }
		set { metadata[key] = newValue }
	}

	func log(event: LogEvent) {
		messages.withLock { $0.append(event.message.description) }
	}
}
