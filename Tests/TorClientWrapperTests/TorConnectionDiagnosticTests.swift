import Foundation
import Testing
@testable import TorClientWrapper

@Suite("Connection diagnostics")
struct TorConnectionDiagnosticTests {
    private typealias Diagnostic = TorConnectionDiagnostic

    @Test func inactivityAtThirtySecondsDoesNotClassifyAnError() {
        let start = ContinuousClock.now
        let load = Diagnostic.Load(at: start)
        #expect(!load.isStalled(after: .seconds(30), at: start + .milliseconds(29_999)))
        #expect(load.isStalled(after: .seconds(30), at: start + .seconds(30)))
        #expect(!load.isStalled(after: .zero, at: start + .seconds(30)))
        let report = load.report(.other, health: .unknown, at: start + .seconds(30))
        #expect(report.failure == .other)
        #expect(report.elapsed == .seconds(30))
        #expect(report.idle == .seconds(30))
    }

    @Test func progressResetsIdleTimeOnly() {
        let start = ContinuousClock.now
        var load = Diagnostic.Load(at: start)
        load.madeProgress(at: start + .seconds(22))
        load.madeProgress(at: start + .seconds(3)) // delayed earlier callback
        #expect(!load.isStalled(after: .seconds(30), at: start + .seconds(30)))
        #expect(load.isStalled(after: .seconds(30), at: start + .seconds(52)))
        let report = load.report(.requestTimeout, health: .circuitAndListener, at: start + .seconds(30))
        #expect(report.elapsed == .seconds(30))
        #expect(report.idle == .seconds(8))
    }

    @Test func classifiesOnlyKnownTimeoutsAndCancellations() {
        #expect(Diagnostic.Failure(URLError(.timedOut)) == .requestTimeout)
        #expect(Diagnostic.Failure(URLError(.cancelled)) == .cancelled)
        #expect(Diagnostic.Failure(CancellationError()) == .cancelled)
        #expect(Diagnostic.Failure(TorError.bootstrapTimeout) == .bootstrapTimeout)
        #expect(Diagnostic.Failure(TorControlError.timedOut(command: "GETINFO")) == .controlTimeout)
        #expect(Diagnostic.Failure(TorControlError.socketClosed) == .other)
        let unrelated = NSError(domain: "example.invalid", code: NSURLErrorTimedOut)
        #expect(Diagnostic.Failure(unrelated) == .other)
    }

    @Test func circuitAndListenerOutweighStaleBootstrapAndLiveness() {
        for live in [true, false] {
            for circuit in [true, false] {
                for listener in [true, false] {
                    let snapshot = TorNetworkSnapshot(
                        circuitEstablished: circuit, networkLive: live,
                        bootstrapProgress: 100, socksPorts: listener ? [12345] : []
                    )
                    let expected: Diagnostic.Health = circuit
                        ? (listener ? .circuitAndListener : .noListener)
                        : (listener ? .noCircuit : .neither)
                    #expect(Diagnostic.Health(snapshot: snapshot) == expected)
                }
            }
        }
    }

    @Test func probeTimeoutDoesNotReplaceOriginalFailure() {
        let health = Diagnostic.Health(probeError: TorControlError.timedOut(command: "GETINFO"))
        let report = Diagnostic.Load().report(.requestTimeout, health: health)
        #expect(report.failure == .requestTimeout)
        #expect(report.health == .probeTimeout)
        #expect(Diagnostic.Health(probeError: TorControlError.socketClosed) == .unknown)
    }

    @Test func reportDoesNotRetainSensitiveDetails() {
        let secret = "sensitive-test-marker"
        let error = NSError(domain: NSURLErrorDomain, code: NSURLErrorTimedOut,
                            userInfo: [NSLocalizedDescriptionKey: secret])
        let snapshot = TorNetworkSnapshot(circuitEstablished: true, networkLive: true,
                                          bootstrapProgress: 100, socksListeners: [.unix(path: "/" + secret)])
        let report = Diagnostic.Load().report(.init(error), health: .init(snapshot: snapshot))
        var rendered = ""
        dump(report, to: &rendered)
        #expect(!rendered.contains(secret))
        #expect(report.health == .circuitAndListener)
        #expect(report.failure == .requestTimeout)
    }
}
