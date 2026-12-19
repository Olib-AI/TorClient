import Foundation
import XCTest
import WebKit
import PageProbe

final class SampleTests: XCTestCase {
    func testFirstTerminalEventAndRedaction() {
        var sample = NavigationSample()
        sample.response(status: 503, isMainFrame: true)
        sample.response(status: 200, isMainFrame: false)
        let error = NSError(domain: NSURLErrorDomain, code: NSURLErrorTimedOut,
                            userInfo: [NSLocalizedDescriptionKey: "SECRET_EXAMPLE"])
        let report = sample.finish(.failed(error))
        XCTAssertEqual(report.outcome, "request-timeout")
        XCTAssertEqual(report.status, 503)
        XCTAssertEqual(report.syntheticMarker, .unknown)
        sample.redirected()
        sample.syntheticMarker(returned: true)
        XCTAssertEqual(report, sample.finish(.torControlTimeout))
        XCTAssertFalse(String(reflecting: sample).contains("SECRET_EXAMPLE"))
    }

    func testIndependentFailures() {
        let cases: [(NavigationSample.End, String)] = [
            (.failed(URLError(.httpTooManyRedirects)), "too-many-redirects"),
            (.failed(URLError(.cannotFindHost)), "host-lookup-failed"),
            (.failed(URLError(.cancelled)), "cancelled"),
            (.failed(URLError(.secureConnectionFailed)), "secure-connection-failed"),
            (.failed(NSError(domain: "other", code: NSURLErrorTimedOut)), "unclassified-failure"),
            (.failed(NSError(domain: WKError.errorDomain, code: 1)), "webkit-failure"),
            (.webProcessTerminated, "web-process-ended"),
            (.torBootstrapTimeout, "tor-bootstrap-timeout"),
            (.torControlTimeout, "tor-control-timeout")
        ]
        for (event, expected) in cases {
            var sample = NavigationSample()
            XCTAssertEqual(sample.finish(event).outcome, expected)
        }
    }

    func testCountIsNotProofOfLoop() {
        var sample = NavigationSample()
        for _ in 0..<500 { sample.redirected() }
        sample.response(status: 200, isMainFrame: true)
        let report = sample.finish(.finished)
        XCTAssertEqual(report.redirects, 255)
        XCTAssertEqual(report.outcome, "http-2xx")
    }
}

extension SampleTests {
    func testInformationalResponseIsNotFinal() {
        var sample = NavigationSample()
        sample.response(status: 103, isMainFrame: true)
        let report = sample.finish(.failed(URLError(.timedOut)))
        XCTAssertNil(report.status)
        XCTAssertEqual(report.outcome, "request-timeout")
    }

    func testProxyEvidenceIsOptionalAndMatched() {
        for local in [false, true] {
            var sample = NavigationSample(attempt: 20)
            sample.proxyResponse(attempt: 20, hop: 0, status: 303, generatedLocally: true)
            sample.redirected()
            sample.proxyResponse(attempt: 19, hop: 1, status: 503, generatedLocally: !local)
            sample.proxyResponse(attempt: 20, hop: 0, status: 503, generatedLocally: !local)
            sample.response(status: 503, isMainFrame: true)
            sample.proxyResponse(attempt: 20, hop: 1, status: 503, generatedLocally: local)
            let r = sample.finish(.finished)
            XCTAssertEqual(r.source, local ? .local : .forwarded)
            XCTAssertEqual(r.redirects, 1)
            sample.proxyResponse(attempt: 20, hop: 1, status: 503, generatedLocally: !local)
            XCTAssertEqual(sample.finish(.torControlTimeout), r)
        }
    }

    func testUnknownOnMismatchOrAmbiguity() {
        for conflict in [false, true] {
            var sample = NavigationSample(attempt: 1)
            sample.response(status: 503, isMainFrame: true)
            sample.proxyResponse(attempt: 1, hop: 0, status: conflict ? 503 : 200, generatedLocally: true)
            if conflict {
                sample.proxyResponse(attempt: 1, hop: 0, status: 503, generatedLocally: false)
            }
            XCTAssertEqual(sample.finish(.finished).source, .unknown)
        }
    }

    func testMissingProxyEvidenceNeverGuessesSource() {
        for status in [200, 403, 429, 503] {
            var sample = NavigationSample()
            sample.response(status: status, isMainFrame: true)
            XCTAssertEqual(sample.finish(.finished).source, .unknown)
        }
    }

    func testFailureAfterRedirectDoesNotInheritEarlierResponse() {
        var sample = NavigationSample(attempt: 7)
        sample.response(status: 303, isMainFrame: true)
        sample.proxyResponse(attempt: 7, hop: 0, status: 303, generatedLocally: false)
        sample.redirected()
        sample.response(status: 503, isMainFrame: false)
        sample.proxyResponse(attempt: 7, hop: 0, status: 503, generatedLocally: true)
        let report = sample.finish(.failed(URLError(.timedOut)))
        XCTAssertEqual(report.outcome, "request-timeout")
        XCTAssertNil(report.status)
        XCTAssertEqual(report.source, .unknown)
        XCTAssertEqual(report.redirects, 1)
        sample.response(status: 200, isMainFrame: true)
        XCTAssertEqual(report, sample.finish(.finished))
    }
}
