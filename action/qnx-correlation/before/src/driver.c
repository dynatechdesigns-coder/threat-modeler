#include <sys/neutrino.h>

int main(void) {
    return ThreadCtl(_NTO_TCTL_IO, 0) == -1;
}
