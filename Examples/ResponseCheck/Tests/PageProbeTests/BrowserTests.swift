import XCTest
import Foundation
import WebKit
import PageProbe

private enum CheckError: Error { case harnessDeadline, loadRejected }

/// Dedicated test view only. Production apps should forward observations from
/// their existing delegate, preserving all of its navigation policies.
@MainActor
private final class Driver: NSObject, WKNavigationDelegate {
    private let view: WKWebView
    private var sample = NavigationSample()
    private var navigation: WKNavigation?
    private var markerRoute = false
    private var expectedTrialURL: URL?
    private var waiting: CheckedContinuation<NavigationSample.Result, Error>?
    private var timer: Task<Void, Never>?

    override init() {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.defaultWebpagePreferences.allowsContentJavaScript = false
        view = WKWebView(frame: CGRect(x: 0, y: 0, width: 390, height: 800), configuration: config)
        super.init()
        view.navigationDelegate = self
    }

    func run(_ path: String, post: Bool = false) async throws -> NavigationSample.Result {
        precondition(waiting == nil)
        sample = NavigationSample()
        markerRoute = post && !path.hasPrefix("trial/")
        let url = URL(string: "http://127.0.0.1:\(fixturePort)/\(path)")!
        expectedTrialURL = path.hasPrefix("trial/") ? url : nil
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData)
        if post {
            request.httpMethod = "POST"
            request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
            request.httpBody = Data("demo=sample".utf8)
        }
        return try await withCheckedThrowingContinuation { continuation in
            waiting = continuation
            guard let token = view.load(request) else {
                waiting = nil
                continuation.resume(throwing: CheckError.loadRejected)
                return
            }
            navigation = token
            timer = Task { @MainActor [weak self] in
                do { try await Task.sleep(nanoseconds: 20_000_000_000) } catch { return }
                guard let self, let pending = self.waiting else { return }
                self.waiting = nil
                self.navigation = nil
                self.view.stopLoading()
                pending.resume(throwing: CheckError.harnessDeadline)
            }
        }
    }

    private func complete(_ end: NavigationSample.End) {
        guard let pending = waiting else { return }
        waiting = nil
        timer?.cancel()
        navigation = nil
        pending.resume(returning: sample.finish(end))
    }

    func webView(_ webView: WKWebView, didReceiveServerRedirectForProvisionalNavigation token: WKNavigation!) {
        if let active = navigation, active === token { sample.redirected() }
    }

    func webView(_ webView: WKWebView, decidePolicyFor response: WKNavigationResponse) async -> WKNavigationResponsePolicy {
        if waiting != nil, response.isForMainFrame {
            let status = (response.response as? HTTPURLResponse)?.statusCode
            sample.response(status: status, isMainFrame: true)
            // Only this local server defines 200/409/412 as marker signals.
            if markerRoute {
                switch status {
                case 200: sample.syntheticMarker(returned: true)
                case 409, 412: sample.syntheticMarker(returned: false)
                default: break
                }
            }
        }
        return .allow
    }

    func webView(_ webView: WKWebView, didFinish token: WKNavigation!) {
        if let active = navigation, active === token {
            if let expected = expectedTrialURL {
                // This comparison is restricted to fixed simulator URLs.
                XCTAssertTrue(webView.url == expected, "Unexpected final fixture address")
            }
            complete(.finished)
        }
    }
    func webView(_ webView: WKWebView, didFail token: WKNavigation!, withError error: Error) {
        if let active = navigation, active === token { complete(.failed(error)) }
    }
    func webView(_ webView: WKWebView, didFailProvisionalNavigation token: WKNavigation!, withError error: Error) {
        if let active = navigation, active === token { complete(.failed(error)) }
    }
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        complete(.webProcessTerminated)
    }
}

final class BrowserTests: XCTestCase {
    @MainActor
    func testWebKitOnLoopback() async throws {
        guard fixturePort > 0 else { throw XCTSkip("Use Run-on-Mac.command for the loopback test.") }
        let view = Driver()
        let cases = [("200", "http-2xx"), ("503", "http-server-error"),
                     ("403", "http-client-error"), ("429", "rate-limited")]
        for (path, expected) in cases {
            let r = try await view.run(path)
            print("CHECK status-\(path) \(r.outcome)")
            XCTAssertEqual(r.status, Int(path))
            XCTAssertEqual(r.outcome, expected)
            XCTAssertEqual(r.syntheticMarker, .unknown)
        }
        for path in ["keep", "drop", "preserve"] {
            let seed = try await view.run("seed")
            XCTAssertEqual(seed.status, 200)
            let r = try await view.run(path, post: true)
            print("CHECK \(path) \(r.outcome) status=\(r.status ?? 0) marker=\(r.syntheticMarker.rawValue) redirects=\(r.redirects)")
            XCTAssertEqual(r.status, path == "drop" ? 409 : 200)
            XCTAssertEqual(r.outcome, path == "drop" ? "http-client-error" : "http-2xx")
            XCTAssertEqual(r.syntheticMarker, path == "drop" ? .missing : .returned)
            XCTAssertGreaterThanOrEqual(r.redirects, 1)
        }
        let trials = [("direct200", 200, 0), ("direct503", 503, 0),
                      ("local503", 503, 0), ("return303", 200, 1),
                      ("return307", 200, 1), ("return503", 503, 1)]
        for (name, code, hops) in trials {
            let path = "trial/" + name
            let form = try await view.run(path)
            XCTAssertEqual(form.status, 200)
            let r = try await view.run(path, post: true)
            print("CHECK trial \(name) status=\(r.status ?? 0) redirects=\(r.redirects) source=\(r.source.rawValue)")
            XCTAssertEqual(r.status, code)
            XCTAssertEqual(r.outcome, code == 200 ? "http-2xx" : "http-server-error")
            XCTAssertEqual(r.redirects, hops)
            XCTAssertEqual(r.syntheticMarker, .unknown)
            // WebKit receives no private gateway evidence. Guessing here is a bug.
            XCTAssertEqual(r.source, .unknown)
        }
        print("CHECK trial suite finished")
        let loop = try await view.run("a")
        print("CHECK loop \(loop.outcome) redirects=\(loop.redirects)")
        XCTAssertEqual(loop.outcome, "too-many-redirects")
        XCTAssertGreaterThan(loop.redirects, 0)
        print("CHECK WebKit fixture finished")
    }
}
