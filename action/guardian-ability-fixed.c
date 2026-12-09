#include <sys/neutrino.h>
#include <sys/procmgr.h>

/* Least privilege: explicitly deny ability management (ABLE_PRIV) and grant
   only the I/O ability this driver actually needs. The scanner reports no
   qnx-ability-priv-grant finding here because DENY wins and no single
   ability specification pairs ALLOW with ABLE_PRIV. Static-analysis
   fixture: scanned, not executed. */
int setup_privileges(void) {
    procmgr_ability(0,
        PROCMGR_AOP_DENY | PROCMGR_AID_ABLE_PRIV,
        PROCMGR_AOP_ALLOW | PROCMGR_AID_IO,
        PROCMGR_AID_EOL);
    return 0;
}

int main(void) {
    setup_privileges();
    return 0;
}
