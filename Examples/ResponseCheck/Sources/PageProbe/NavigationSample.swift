import Foundation
import WebKit
import ProbeCore

/// One value per main-frame attempt. Never supply a URL, raw response or form body.
public struct NavigationSample {
    /// First terminal event for this attempt. The error is classified immediately.
    public enum End {
        /// WebKit completed the load, including HTTP error documents.
        case finished
        /// The web content process exited during this navigation.
        case webProcessTerminated
        /// Tor explicitly reported that bootstrap timed out.
        case torBootstrapTimeout
        /// A Tor control operation itself timed out.
        case torControlTimeout
        /// An original load error, never a subsequent health check.
        case failed(Error)
    }
    /// Test-only result for a known dummy marker in the loopback fixture.
    public enum Marker: String, Equatable, Sendable {
        /// No test contract applied.
        case unknown
        /// The fixture confirmed the expected marker.
        case returned
        /// The fixture reported an absent or incorrect marker.
        case missing
    }
    /// What the observing intermediary did with the final document.
    public enum Source: String, Equatable, Sendable {
        /// No reliable, matching evidence was supplied.
        case unknown
        /// Passed through by this intermediary. The original author is unknown.
        case forwarded
        /// Created by this intermediary.
        case local
    }
    /// Value-only summary for the host to display in memory.
    public struct Result: Equatable, Sendable {
        /// Response attribution, independent of the HTTP status.
        public let source: Source
        /// Terminal category. A failure takes precedence over the observed status.
        public let outcome: String
        /// Last main-frame HTTP code in 200...599 on this hop, if observed.
        public let status: Int?
        /// Observed server redirects, saturating at 255.
        public let redirects: Int
        /// Controlled fixture result. Leave unknown in a browser.
        public let syntheticMarker: Marker
    }
    private var state = PPObservation()
    /// The first completed summary, or nil while the navigation is active.
    public private(set) var result: Result?
    private var trace = PPTrace()
    /// Begin a sample without a proxy correlation ID.
    public init() {}
    /// Use a nonzero, unique, in-memory attempt ID shared with the host.
    /// With no matchable proxy instrumentation use init() and keep source unknown.
    public init(attempt: UInt64) { pp_trace_begin(&trace, attempt) }

    /// Only call for a positively correlated main-document response from a
    /// trusted, in-process observer. Do not derive this from page data.
    public mutating func proxyResponse(attempt: UInt64, hop: UInt32, status: Int,
                                       generatedLocally: Bool) {
        guard result == nil else { return }
        pp_trace_evidence(&trace, attempt, hop, Int32(clamping: status),
                          generatedLocally ? 1 : 0)
    }

    /// Record a main-document response. Ignore subframes and interim 1xx codes.
    public mutating func response(status: Int?, isMainFrame: Bool) {
        guard result == nil else { return }
        pp_response(&state, Int32(clamping: status ?? 0), isMainFrame ? 1 : 0)
    }
    /// Advance to the next server hop, clearing prior status and source evidence.
    public mutating func redirected() {
        guard result == nil else { return }
        pp_redirect(&state)
        pp_trace_redirect(&trace)
    }

    /// Only for a controlled endpoint with a known, dummy cookie contract.
    public mutating func syntheticMarker(returned: Bool) {
        guard result == nil else { return }
        pp_synthetic_marker(&state, returned ? 1 : 0)
    }

    /// The first terminal event freezes the result. Errors are classified and discarded.
    @discardableResult
    public mutating func finish(_ end: End) -> Result {
        if let result { return result }
        let event: PPEvent
        switch end {
        case .finished: event = PPFinished
        case .webProcessTerminated: event = PPProcessTerminated
        case .torBootstrapTimeout: event = PPTorBootstrap
        case .torControlTimeout: event = PPTorControl
        case .failed(let error): event = Self.failure(error)
        }
        let origin = pp_trace_finish(&trace, state.http)
        let report = Result(
            source: origin == 2 ? .local : (origin == 1 ? .forwarded : .unknown),
            outcome: String(cString: pp_outcome(state, event)),
            status: state.http == 0 ? nil : Int(state.http),
            redirects: Int(state.redirects),
            syntheticMarker: state.session == 1 ? .returned : (state.session == 2 ? .missing : .unknown)
        )
        result = report
        return report
    }

    private static func failure(_ error: Error) -> PPEvent {
        if error is CancellationError { return PPCancelled }
        let ns = error as NSError
        if ns.domain == WKError.errorDomain {
            return ns.code == WKError.Code.webContentProcessTerminated.rawValue
                ? PPProcessTerminated : PPWebKit
        }
        guard ns.domain == NSURLErrorDomain else { return PPUnknown }
        switch ns.code {
        case NSURLErrorTimedOut: return PPTimeout
        case NSURLErrorCancelled: return PPCancelled
        case NSURLErrorHTTPTooManyRedirects: return PPRedirectLimit
        case NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed: return PPHostLookup
        case NSURLErrorCannotConnectToHost, NSURLErrorNetworkConnectionLost,
             NSURLErrorNotConnectedToInternet: return PPConnection
        case NSURLErrorSecureConnectionFailed, NSURLErrorServerCertificateUntrusted,
             NSURLErrorServerCertificateHasBadDate, NSURLErrorServerCertificateHasUnknownRoot,
             NSURLErrorServerCertificateNotYetValid: return PPTransportSecurity
        default: return PPUnknown
        }
    }
}
