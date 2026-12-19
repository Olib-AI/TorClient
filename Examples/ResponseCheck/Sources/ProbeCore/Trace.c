#include "Trace.h"

void pp_trace_begin(PPTrace *t, uint64_t attempt) {
    *t = (PPTrace){ .attempt = attempt };
}

void pp_trace_redirect(PPTrace *t) {
    if (t->frozen) return;
    t->code = t->origin = 0;
    if (t->hop == UINT32_MAX) t->attempt = 0;
    else ++t->hop;
}

void pp_trace_evidence(PPTrace *t, uint64_t attempt, uint32_t hop,
                       int32_t status, int32_t local) {
    if (t->frozen || !attempt || attempt != t->attempt || hop != t->hop) return;
    if (status < 200 || status > 599 || (local != 0 && local != 1) ||
        (t->origin && (t->code != status || t->origin != local + 1))) {
        t->origin = -1;
        return;
    }
    t->origin = local + 1;
    t->code = status;
}

int32_t pp_trace_finish(PPTrace *t, int32_t observed_status) {
    if (!t->frozen) {
        if (t->origin < 0 || t->code != observed_status) t->origin = 0;
        t->frozen = 1;
    }
    return t->origin;
}
