import Logging
import struct os.OSAllocatedUnfairLock
import Testing
@testable import EudiWalletKit

@Test func existingLoggerFollowsOutputLevelChanges() throws {
	let dynamicLevel = OSAllocatedUnfairLock(initialState: Logger.Level.warning)
	let dynamicEvents = OSAllocatedUnfairLock(initialState: [LogEvent]())
	let fixedEvents = OSAllocatedUnfairLock(initialState: [LogEvent]())
	let logger = Logger(label: "dynamic-multiplex-test") { _ in
		DynamicMultiplexLogHandler(handlers: [
			RecordingLogHandler(level: { dynamicLevel.withLock { $0 } }, events: dynamicEvents),
			RecordingLogHandler(level: { .warning }, events: fixedEvents)
		])
	}

	logger.info("Before enabling info")
	dynamicLevel.withLock { $0 = .info }
	logger.info("After enabling info", metadata: ["test.field": "test value"])
	logger.warning("Both outputs")
	dynamicLevel.withLock { $0 = .error }
	logger.warning("Fixed output only")

	let receivedByDynamicOutput = dynamicEvents.withLock { $0 }
	#expect(receivedByDynamicOutput.map { $0.message.description } == ["After enabling info", "Both outputs"])
	let infoEvent = try #require(receivedByDynamicOutput.first)
	#expect(infoEvent.metadata?["test.field"] == .string("test value"))
	#expect(fixedEvents.withLock { $0.map { $0.message.description } } == ["Both outputs", "Fixed output only"])
}

private struct RecordingLogHandler: LogHandler {
	let level: @Sendable () -> Logger.Level
	let events: OSAllocatedUnfairLock<[LogEvent]>
	private var logLevelOverride: Logger.Level?
	var metadata: Logger.Metadata = [:]
	var metadataProvider: Logger.MetadataProvider?

	init(level: @escaping @Sendable () -> Logger.Level, events: OSAllocatedUnfairLock<[LogEvent]>) {
		self.level = level
		self.events = events
	}

	var logLevel: Logger.Level {
		get { logLevelOverride ?? level() }
		set { logLevelOverride = newValue }
	}

	subscript(metadataKey key: String) -> Logger.Metadata.Value? {
		get { metadata[key] }
		set { metadata[key] = newValue }
	}

	func log(event: LogEvent) {
		events.withLock { $0.append(event) }
	}
}
