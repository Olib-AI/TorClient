#include "ProbeCore.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    PPObservation s = {0};
    for (int code = 100; code < 200; code++) {
        pp_response(&s, code, 1);
        assert(!s.http);
    }
    pp_response(&s, 200, 1);
    pp_synthetic_marker(&s, 1);
    pp_response(&s, 503, 0);
    assert(s.http == 200 && s.session == 1);
    pp_response(&s, 503, 1);
    assert(s.http == 503 && s.session == 0);
    PPTrace t;
    /* A timeout after a redirect has no final status. Neither an old
       proxy event nor a subframe may supply one. */
    s = (PPObservation){0};
    pp_trace_begin(&t, 7);
    pp_response(&s, 303, 1);
    pp_trace_evidence(&t, 7, 0, 303, 0);
    pp_trace_redirect(&t);
    pp_redirect(&s);
    pp_response(&s, 503, 0);
    pp_trace_evidence(&t, 7, 0, 503, 1);
    assert(s.http == 0 && s.redirects == 1 && !pp_trace_finish(&t, s.http));
    assert(strcmp(pp_outcome(s, PPTimeout), "request-timeout") == 0);
    puts("PASS  timeout after redirect ignores earlier response and subframe");
    for (int code = 200; code <= 599; code++) {
        for (int local = 0; local <= 1; local++) {
            pp_trace_begin(&t, 42);
            pp_trace_evidence(&t, 41, 0, code, !local);
            pp_trace_evidence(&t, 42, 0, code, !local);
            pp_trace_redirect(&t);
            pp_trace_evidence(&t, 42, 0, code, !local);
            pp_trace_evidence(&t, 41, 1, code, !local);
            pp_trace_evidence(&t, 42, 1, code, local);
            pp_trace_evidence(&t, 42, 1, code, local);
            assert(pp_trace_finish(&t, code) == local + 1);
            pp_trace_redirect(&t);
            pp_trace_evidence(&t, 42, 1, code, !local);
            assert(pp_trace_finish(&t, 0) == local + 1);
            pp_trace_begin(&t, 42);
            pp_trace_evidence(&t, 42, 0, code, local);
            assert(pp_trace_finish(&t, code + 1) == 0);
            pp_trace_begin(&t, 42);
            pp_trace_evidence(&t, 42, 0, code, local);
            pp_trace_evidence(&t, 42, 0, code, !local);
            pp_trace_evidence(&t, 42, 0, code, local);
            assert(pp_trace_finish(&t, code) == 0);
        }
    }
    pp_trace_begin(&t, 0);
    pp_trace_evidence(&t, 0, 0, 503, 1);
    assert(!pp_trace_finish(&t, 503));
    pp_trace_begin(&t, 16);
    t.hop = UINT32_MAX;
    pp_trace_redirect(&t);
    pp_trace_evidence(&t, 16, 0, 503, 1);
    assert(!pp_trace_finish(&t, 503));
    puts("PASS  100 informational codes, 800 status/source pairs, stale, conflicting and late events");
}
