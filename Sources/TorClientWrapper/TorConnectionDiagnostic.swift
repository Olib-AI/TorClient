// Opt-in diagnostics for a single load. No global state or automatic logging.
import Foundation

/// A point-in-time observation. A working circuit and listener cannot establish
/// whether a particular destination responded or a web view rendered the page.
public struct TorConnectionDiagnostic: Sendable, Equatable {
    public enum Failure: String, Sendable, Equatable {
        case requestTimeout, controlTimeout, bootstrapTimeout, cancelled, other

        /// Keep only the error category. Never retain userInfo or reply text.
        public init(_ error: any Error) {
            if let control = error as? TorControlError, case .timedOut = control {
                self = .controlTimeout
            } else if let tor = error as? TorError, case .bootstrapTimeout = tor {
                self = .bootstrapTimeout
            } else if error is CancellationError {
                self = .cancelled
            } else {
                let ns = error as NSError
                switch (ns.domain, ns.code) {
                case (NSURLErrorDomain, NSURLErrorTimedOut): self = .requestTimeout
                case (NSURLErrorDomain, NSURLErrorCancelled): self = .cancelled
                default: self = .other
                }
            }
        }
    }

    public enum Health: String, Sendable, Equatable {
        case stopped, disabled, transitioning
        case circuitAndListener, noCircuit, noListener, neither
        case probeTimeout, unknown

        init(snapshot: TorNetworkSnapshot) {
            switch (snapshot.circuitEstablished, !snapshot.socksListeners.isEmpty) {
            case (true, true): self = .circuitAndListener
            case (false, true): self = .noCircuit
            case (true, false): self = .noListener
            case (false, false): self = .neither
            }
        }

        init(probeError: any Error) {
            if let error = probeError as? TorControlError, case .timedOut = error {
                self = .probeTimeout
            } else {
                self = .unknown
            }
        }
    }

    public let failure: Failure
    public let health: Health
    public let elapsed: Duration
    public let idle: Duration

    /// One instance per navigation. The caller supplies meaningful progress
    /// events and polls isStalled only while the load is active. Never retries,
    /// cancels, schedules a timer, or modifies the host application's deadlines.
    public struct Load: Sendable {
        private let start: ContinuousClock.Instant
        private var lastProgress: ContinuousClock.Instant

        public init(at start: ContinuousClock.Instant = .now) {
            self.start = start
            self.lastProgress = start
        }

        public mutating func madeProgress(at instant: ContinuousClock.Instant = .now) {
            lastProgress = max(lastProgress, instant)
        }

        /// A local observation of inactivity, independent of any actual timeout.
        public func isStalled(after limit: Duration, at now: ContinuousClock.Instant = .now) -> Bool {
            limit > .zero && lastProgress.duration(to: now) >= limit
        }

        /// Freeze the timing at failure, before any asynchronous health check.
        public func report(
            _ failure: Failure, health: Health, at instant: ContinuousClock.Instant = .now
        ) -> TorConnectionDiagnostic {
            TorConnectionDiagnostic(
                failure: failure, health: health,
                elapsed: max(.zero, start.duration(to: instant)),
                idle: max(.zero, lastProgress.duration(to: instant))
            )
        }
    }
}
