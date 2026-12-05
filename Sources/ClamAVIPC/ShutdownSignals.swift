import Darwin
import Foundation

/// Only the service executable installs these process-wide handlers.
final class ShutdownSignals: @unchecked Sendable {
    let stream: AsyncStream<Void>
    private let continuation: AsyncStream<Void>.Continuation
    private let sources: [DispatchSourceSignal]
    init() {
        let pair = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        stream = pair.stream
        continuation = pair.continuation
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        sources = [SIGTERM, SIGINT].map { value in
            let source = DispatchSource.makeSignalSource(signal: value, queue: .global(qos: .utility))
            source.setEventHandler { pair.continuation.yield(()); pair.continuation.finish() }
            source.resume()
            return source
        }
    }
    deinit {
        for source in sources { source.cancel() }
        continuation.finish()
        signal(SIGTERM, SIG_DFL)
        signal(SIGINT, SIG_DFL)
    }
}
