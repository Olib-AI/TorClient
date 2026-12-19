#include "ProbeCore.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define IS(event, label) assert(!strcmp(pp_outcome(s, event), label))
int main(void) {
    PPObservation s = {0};
    IS(PPFinished, "no-final-http-status");
    pp_response(&s, 200, 1);
    pp_response(&s, 503, 0);
    IS(PPFinished, "http-2xx");
    pp_synthetic_marker(&s, 1);
    assert(s.session == 1);
    pp_redirect(&s);
    assert(s.http == 0 && s.redirects == 1 && s.session == 0);
    pp_response(&s, 303, 1);
    IS(PPFinished, "http-3xx");
    pp_synthetic_marker(&s, 0);
    assert(s.session == 2);
    pp_response(&s, 403, 1);
    IS(PPFinished, "http-client-error");
    pp_response(&s, 429, 1);
    IS(PPFinished, "rate-limited");
    pp_response(&s, 503, 1);
    IS(PPFinished, "http-server-error");
    IS(PPTimeout, "request-timeout");
    assert(s.http == 503);
    IS(PPRedirectLimit, "too-many-redirects");
    IS(PPCancelled, "cancelled");
    IS(PPHostLookup, "host-lookup-failed");
    IS(PPConnection, "connection-failed");
    IS(PPTransportSecurity, "secure-connection-failed");
    IS(PPWebKit, "webkit-failure");
    IS(PPProcessTerminated, "web-process-ended");
    IS(PPTorBootstrap, "tor-bootstrap-timeout");
    IS(PPTorControl, "tor-control-timeout");
    IS(PPUnknown, "unclassified-failure");
    pp_response(&s, 600, 1);
    assert(s.http == 0);
    for (int n = 0; n < 400; n++) pp_redirect(&s);
    assert(s.redirects == 255);
    puts("PASS  core outcomes, terminal priority, frame filtering, marker state and boundaries");
}
