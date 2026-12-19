#ifndef PAGE_PROBE_TRACE_H
#define PAGE_PROBE_TRACE_H
#include <stdint.h>

/* Local assertions from the host's own proxy, never from a response header.
   One trace per navigation. Zero ID means the event cannot be correlated. */
typedef struct {
    uint64_t attempt;
    uint32_t hop;
    int32_t code;
    int32_t origin;  /* 0 unavailable, 1 forwarded, 2 generated locally, -1 conflict */
    int32_t frozen;
} PPTrace;

void pp_trace_begin(PPTrace *t, uint64_t attempt);
void pp_trace_redirect(PPTrace *t);
void pp_trace_evidence(PPTrace *t, uint64_t attempt, uint32_t hop,
                       int32_t status, int32_t local);
int32_t pp_trace_finish(PPTrace *t, int32_t observed_status);
#endif
