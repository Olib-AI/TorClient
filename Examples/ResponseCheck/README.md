# ResponseCheck

A standalone Swift 6 example for browser hosts. A local fixture returns the same HTML with different HTTP statuses, including a redirect back to the initial address. A separate test checks how much can be inferred when a controlled intermediary supplies evidence about a response.

The example has no Tor dependency. It adds no products, frameworks or test dependencies to the parent package. It does not start a daemon, browse real sites or use live accounts.

## Run

From this directory on a Mac with Xcode, an installed iPhone simulator running iOS 18 or later, Python 3 and system curl, run `bash Run-on-Mac.command`. The runner starts a loopback fixture and uses a temporary copy of the package. A plain package test skips the WebKit fixture when its port is unset. To run only the portable C, curl and Python checks on Linux or macOS, use `bash checks/portable.sh` with a C compiler and /usr/bin/curl.

| Fixture | Final method | HTTP | Redirects | Controlled gateway |
| --- | --- | ---: | ---: | --- |
| direct200 | POST | 200 | 0 | Forwarded |
| direct503 | POST | 503 | 0 | Forwarded |
| local503 | POST | 503 | 0 | Generated locally |
| return303 | GET | 200 | 1 | Forwarded |
| return307 | POST | 200 | 1 | Forwarded |
| return503 | GET | 503 | 1 | Forwarded |

Each case ends at its own starting address. The simulator uses a nonpersistent WKWebView with content JavaScript disabled and a fixed URLRequest body. It expects `source=unknown` in all six cases because the browser gets no trusted source signal. The test gateway separately verifies the actual method, marker and source. The portable suite checks identical bodies, stale responses across simulated listener changes and correct attribution when the harness supplies trusted observations. The test model makes no claim about how a particular app handles requests.

## Observe without changing navigation

Keep one opt-in sample per top-level attempt, serialized on the host's existing delegate owner. Preserve all navigation policies, timeouts, routing and completion handlers. The test driver's permissive policy belongs only in the isolated fixture.

| Event | Host action |
| --- | --- |
| Start | Create a new `NavigationSample()` and associate it with the current WKNavigation. |
| Server redirect | Call `redirected()` once for the matching navigation. |
| Response policy | Call `response(status:isMainFrame:)` using the numeric HTTP status and WebKit's frame flag. Drop ambiguous observations when loads overlap. |
| Finish or fail | Call `finish(.finished)` or `finish(.failed(error))` once with the original event. Preserve that report before any fallback page. |
| Web process exits | End the active sample with `.webProcessTerminated`. |

Use the parent package's `TorConnectionDiagnostic.Load` separately for timing and local health if needed. A secondary health probe should never overwrite the original error. A redirect count cannot establish a loop, and an HTTP success code cannot establish authentication.

### Optional response source

Only use `NavigationSample(attempt:)` when a trusted local observer can match the main document independently. Use a fresh nonzero in-memory ID and a zero-based hop. Never transmit the ID or infer it from a URL, page, HTTP header, timestamp or request order. Do not inspect encrypted traffic. Omit the observation if an intermediary sees only a tunnel.

```swift
import PageProbe

// Synthetic example. Real calls come from matched callbacks on the same owner.
var sample = NavigationSample(attempt: 7)
sample.redirected()
sample.response(status: 503, isMainFrame: true)
sample.proxyResponse(attempt: 7, hop: 1, status: 503, generatedLocally: false)
let summary = sample.finish(.finished)
```

Here the source is `forwarded`, which describes only the observing intermediary. Without the proxy callback it stays `unknown`. Mismatches or conflicting evidence yield no attribution. The first terminal report is immutable. Do not store or upload reports, log raw errors or provide cookies, destinations, credentials or form data. The synthetic marker belongs exclusively to the test harness.
