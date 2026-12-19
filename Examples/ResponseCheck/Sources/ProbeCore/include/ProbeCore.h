#ifndef PAGE_PROBE_CORE_H
#define PAGE_PROBE_CORE_H
#include <stdint.h>
#include "Trace.h"
typedef enum {
    PPFinished, PPCancelled, PPTimeout, PPRedirectLimit, PPHostLookup,
    PPConnection, PPTransportSecurity, PPWebKit, PPProcessTerminated,
    PPUnknown, PPTorBootstrap, PPTorControl
} PPEvent;

typedef struct {
    int32_t http;
    int32_t redirects;
    int32_t session; /* 0 unknown, 1 expected marker returned, 2 missing */
} PPObservation;

void pp_response(PPObservation *sample, int32_t status, int32_t main_frame);
void pp_redirect(PPObservation *sample);
void pp_synthetic_marker(PPObservation *sample, int32_t returned);
const char *pp_outcome(PPObservation sample, PPEvent terminal);
#endif
