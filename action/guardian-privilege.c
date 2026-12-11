#include <sys/neutrino.h>
#include <sys/syspage.h>

/* Privileged driver setup: requests ELEVATED (level 1) I/O privilege and
   attaches a hardware interrupt handler. Flagged twice:
   - qnx-threadctl-io-priv (CWE-250): _NTO_TCTL_IO_PRIV needs ability level 1.
   - qnx-interrupt-attach (CWE-250): ISR needs I/O privileges plus
     PROCMGR_AID_INTERRUPT. Static-analysis fixture: scanned, not executed. */
static const struct sigevent *isr_handler(void *area, int id) {
    (void)area; (void)id;
    return NULL;
}

int driver_init(void) {
    ThreadCtl(_NTO_TCTL_IO_PRIV, 0);
    InterruptAttach(0, isr_handler, NULL, 0, 0);
    return 0;
}

int main(void) {
    driver_init();
    return 0;
}
