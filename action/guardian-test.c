#include <stdlib.h>
#include <sys/neutrino.h>

int main(void) {
    ThreadCtl(_NTO_TCTL_IO, 0);
    system("echo test");
    return 0;
}