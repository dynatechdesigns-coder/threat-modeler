#include <sys/neutrino.h>

/* Unprivileged worker: processes hardware events delivered by the dedicated
   driver service instead of requesting privilege itself. No ThreadCtl and no
   InterruptAttach, so no qnx-threadctl-io-priv / qnx-interrupt-attach
   finding. Static-analysis fixture: scanned, not executed. */
int handle_event(int code) {
    return code;
}

int main(void) {
    for (;;) {
        int code = 0;
        if (handle_event(code) != 0) break;
        break;
    }
    return 0;
}
