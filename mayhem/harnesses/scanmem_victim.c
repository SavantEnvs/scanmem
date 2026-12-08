/*
 * The process scanmem attaches to. Built UNINSTRUMENTED and static so its address space is small
 * (a few regions) and every scan is fast and deterministic.
 *
 * It holds a fixed known pattern in .data and copies everything it reads from stdin (until EOF,
 * up to sizeof blob) into a .bss buffer and a heap buffer; then it writes one byte to stdout as a
 * "ready" handshake and sleeps until killed.
 */
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <signal.h>
#include <stdint.h>

char pattern[4096] = "hello scanmem world";
volatile int32_t magic_i32 = 0x1337c0de;     /* 322420958 */
volatile double magic_f64 = 3.25;
unsigned char blob[65536];

int main(void)
{
    size_t n = 0;
    ssize_t r;
    unsigned char *heap;

#ifdef PR_SET_PTRACER
    /* let a non-parent scanmem (test.sh) attach under yama ptrace_scope=1 */
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
#endif
    prctl(PR_SET_PDEATHSIG, SIGKILL);
    for (int i = 32; i < (int)sizeof pattern; i++)
        pattern[i] = (char)(i * 7 + (i >> 3));
    while (n < sizeof blob && (r = read(0, blob + n, sizeof blob - n)) > 0)
        n += (size_t)r;
    heap = malloc(n ? n : 1);
    if (heap && n)
        memcpy(heap, blob, n);
    if (write(1, "R", 1) != 1)
        return 1;
    for (;;)
        pause();
}
