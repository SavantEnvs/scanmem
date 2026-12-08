/*
 * libFuzzer harness for libscanmem's command interpreter, sm_backend_exec_cmd() -- the public API
 * GameConqueror and the `scanmem -c` / stdin front end feed command lines to.
 *
 * Per input a fresh, uninstrumented victim process (scanmem_victim, installed beside this binary)
 * is spawned; libscanmem is pointed at it with `pid <victim>` and then every '\n'-separated line of
 * the input is executed as one command.
 *
 *   scanmem-commands (default build): the whole input is command lines; the victim's memory is a
 *     fixed known pattern.
 *   scanmem-memory (-DFUZZ_TARGET_MEMORY): the input is <u16 LE length L><L bytes><command lines>.
 *     The L bytes are written into the victim's .bss and heap before the commands run, so the scan
 *     routines and the match formatters (list/dump/update) see attacker-controlled memory.
 *
 * State kept across inputs, on purpose: the registered command table (read-only after sm_init()).
 * Everything an input can change is reset per input: the options block is restored from the copy
 * taken after init, `pid` runs handler__reset (frees matches and regions), and the victim is killed
 * and respawned so `write`/`set` never leak into the next input.
 *
 * Commands are ALLOW-LISTED by their first token (matched like sm_execcommand: strtok on " \t",
 * strcasecmp). Excluded by design: pid (the harness owns the target), shell/! (runs commands),
 * watch and `set .../<delay>` (loop until interrupted), exit/quit/q/__eof (end the session),
 * help/show (fork a $PAGER), and `dump` with a 4th argument (writes a file named by the input).
 * A first token naming no command goes to the default handler (value scans) and is allowed.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <sys/prctl.h>
#include <sys/wait.h>

#include "scanmem.h"
#include "commands.h"

static char victim_path[PATH_MAX];
static pid_t victim = -1;
static __typeof__(sm_globals.options) initial_options;

static const char *const allowed[] = {
    "set", "list", "delete", "reset", "snapshot", "dregion", "dregions", "lregions", "version",
    "=", "!=", "<", ">", "+", "-", "\"", "update", "write", "option", "dump", NULL,
};

static void kill_victim(void)
{
    if (victim > 0) {
        kill(victim, SIGKILL);
        while (waitpid(victim, NULL, 0) < 0 && errno == EINTR)
            ;
    }
    victim = -1;
}

/* spawn the victim, hand it `blob` on stdin, wait for its ready byte */
static int spawn_victim(const uint8_t *blob, size_t len)
{
    int in[2], out[2];
    char c;

    if (pipe(in) != 0)
        return -1;
    if (pipe(out) != 0) {
        close(in[0]); close(in[1]);
        return -1;
    }
    victim = fork();
    if (victim < 0) {
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        return -1;
    }
    if (victim == 0) {
        dup2(in[0], 0);
        dup2(out[1], 1);
        close(in[0]); close(in[1]); close(out[0]); close(out[1]);
        execl(victim_path, "scanmem_victim", (char *)NULL);
        _exit(127);
    }
    close(in[0]);
    close(out[1]);
    while (len > 0) {
        ssize_t w = write(in[1], blob, len);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            break;
        blob += w;
        len -= (size_t)w;
    }
    close(in[1]);
    ssize_t r;
    while ((r = read(out[0], &c, 1)) < 0 && errno == EINTR)
        ;
    close(out[0]);
    if (r != 1) {
        fprintf(stderr, "fuzz_scanmem: victim %s did not start\n", victim_path);
        abort();
    }
    return 0;
}

static int line_allowed(const char *line)
{
    char *copy = strdup(line), *save = NULL;
    char *tok, *cmd;
    int ok = 0, argc = 0;

    if (!copy)
        return 0;
    cmd = strtok_r(copy, " \t", &save);
    if (cmd == NULL) {
        free(copy);
        return 0;
    }
    for (int i = 0; allowed[i]; i++) {
        if (strcasecmp(cmd, allowed[i]) == 0) {
            ok = 1;
            break;
        }
    }
    if (ok) {
        if (strcasecmp(cmd, "set") == 0 && strchr(line, '/'))
            ok = 0;                 /* set ... /delay loops until interrupted */
        if (strcasecmp(cmd, "dump") == 0) {
            while ((tok = strtok_r(NULL, " \t", &save)) != NULL)
                argc++;
            if (argc > 2)
                ok = 0;             /* dump <addr> <len> <file> writes a file */
        }
    } else {
        /* any other registered command is excluded; no match means the default (value) handler */
        ok = 1;
        for (element_t *np = sm_globals.commands->head; np; np = np->next) {
            command_t *c = np->data;
            if (c->command && strcasecmp(cmd, c->command) == 0) {
                ok = 0;
                break;
            }
        }
    }
    free(copy);
    return ok;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    char self[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    const char *env = getenv("SCANMEM_VICTIM");

    if (env) {
        snprintf(victim_path, sizeof victim_path, "%s", env);
    } else if (n > 0) {
        self[n] = 0;
        char *slash = strrchr(self, '/');
        if (slash)
            *slash = 0;
        snprintf(victim_path, sizeof victim_path, "%s/scanmem_victim", self);
    } else {
        snprintf(victim_path, sizeof victim_path, "./scanmem_victim");
    }
    signal(SIGPIPE, SIG_IGN);

    /* debug=1: keep sm_init() from installing handlers that _exit(1) on SIGSEGV/SIGABRT */
    sm_globals.options.debug = 1;
    if (!sm_init()) {
        fprintf(stderr, "fuzz_scanmem: sm_init failed\n");
        abort();
    }
    sm_globals.options.debug = 0;  /* handlers are not installed now; keep debug chatter off */
    sm_set_backend();
    /* smallest region set (heap, stack, executable, bss) and /proc/<pid>/mem access, so a scan
     * does not depend on being able to PTRACE_ATTACH (an input can still turn ptrace back on) */
    sm_globals.options.region_scan_level = REGION_HEAP_STACK_EXECUTABLE_BSS;
    sm_globals.options.no_ptrace = 1;
    initial_options = sm_globals.options;

    /* backend output goes to stdout; keep it out of the fuzzer's way (stderr keeps reports) */
    if (!getenv("SCANMEM_FUZZ_VERBOSE")) {
        int fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) {
            dup2(fd, 1);
            close(fd);
        }
    }
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const uint8_t *blob = NULL;
    size_t blob_len = 0;
    char cmd[64];

#ifdef FUZZ_TARGET_MEMORY
    if (size < 2)
        return -1;
    blob_len = (size_t)data[0] | ((size_t)data[1] << 8);
    if (blob_len > size - 2)
        blob_len = size - 2;
    blob = data + 2;
    data += 2 + blob_len;
    size -= 2 + blob_len;
#endif

    if (spawn_victim(blob, blob_len) != 0)
        return 0;

    sm_globals.options = initial_options;
    sm_globals.exit = 0;
    sm_globals.stop_flag = false;
    snprintf(cmd, sizeof cmd, "pid %d", (int)victim);
    sm_backend_exec_cmd(cmd);

    char *s = malloc(size + 1);
    if (!s)
        abort();
    memcpy(s, data, size);
    s[size] = 0;
    for (char *l = s; l;) {
        char *e = memchr(l, '\n', (size_t)(s + size - l));
        if (e)
            *e = 0;
        if (*l && line_allowed(l))
            sm_backend_exec_cmd(l);
        l = e ? e + 1 : NULL;
    }
    free(s);

    /* drop matches/regions and the attachment, then the victim */
    sm_backend_exec_cmd("reset");
    sm_detach(sm_globals.target);
    sm_globals.target = 0;
    kill_victim();
    return 0;
}
