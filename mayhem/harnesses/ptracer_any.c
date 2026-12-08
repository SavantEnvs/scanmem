/*
 * test.sh helper: allow any process of the same uid to ptrace us, then exec the real program.
 * upstream test/sm_test.sh starts memfake as a SIBLING of scanmem, which yama ptrace_scope=1
 * (the usual container default) forbids; the yama exception survives execve.
 * usage: ptracer_any <program> [args...]
 */
#include <stdio.h>
#include <unistd.h>
#include <sys/prctl.h>

int main(int argc, char **argv)
{
    if (argc < 2)
        return 2;
#ifdef PR_SET_PTRACER
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
#endif
    execv(argv[1], argv + 1);
    perror("execv");
    return 127;
}
