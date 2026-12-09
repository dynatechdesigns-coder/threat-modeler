#include <sys/neutrino.h>
#include <sys/procmgr.h>

/* Over-broad ability grant: this process receives ABLE_PRIV, the ability
   to manage (grant) further privileges. A compromised process holding
   ABLE_PRIV can widen its own privileges. Flagged by qnx-ability-priv-grant
   (CWE-269). Static-analysis fixture: compile verified for the two
   guardian-test fixtures only; this file is scanned, not executed. */
int setup_privileges(void) {
    procmgr_ability(0,
        PROCMGR_AOP_ALLOW | PROCMGR_AID_ABLE_PRIV,
        PROCMGR_AID_EOL);
    return 0;
}

int main(void) {
    setup_privileges();
    return 0;
}
