#include "ProbeCore.h"

void pp_response(PPObservation *s, int32_t code, int32_t main_frame) {
    if (!main_frame || (code >= 100 && code < 200)) return;
    s->http = code >= 200 && code <= 599 ? code : 0;
    s->session = 0; /* A marker belongs only to the response that set it. */
}
void pp_redirect(PPObservation *s) {
    if (s->redirects < 255) ++s->redirects;
    s->http = 0; /* Do not report an intermediate response as the final one. */
    s->session = 0;
}
void pp_synthetic_marker(PPObservation *s, int32_t returned) {
    s->session = returned ? 1 : 2;
}
const char *pp_outcome(PPObservation s, PPEvent terminal) {
    switch (terminal) {
        case PPCancelled: return "cancelled";
        case PPTimeout: return "request-timeout";
        case PPRedirectLimit: return "too-many-redirects";
        case PPHostLookup: return "host-lookup-failed";
        case PPConnection: return "connection-failed";
        case PPTransportSecurity: return "secure-connection-failed";
        case PPWebKit: return "webkit-failure";
        case PPProcessTerminated: return "web-process-ended";
        case PPTorBootstrap: return "tor-bootstrap-timeout";
        case PPTorControl: return "tor-control-timeout";
        case PPFinished: break;
        default: return "unclassified-failure";
    }
    if (s.http == 429) return "rate-limited";
    if (s.http >= 500) return "http-server-error";
    if (s.http >= 400) return "http-client-error";
    if (s.http >= 300) return "http-3xx";
    if (s.http >= 200) return "http-2xx";
    return "no-final-http-status";
}
