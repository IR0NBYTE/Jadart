// Where the engine's time goes, for whoever works on it: jd_prof_start(hz) has the
// system interrupt this process that many times a second (of the clock on the wall:
// the timers of CPU time are no finer than the system's own tick), and each time
// the place it runs at and its callers are noted (the callers only where the code was
// compiled with -fno-omit-frame-pointer). jd_prof_dump(path) stops it and writes the
// notes: the address the library is loaded at, then for each interruption a count and
// that many addresses, innermost first. Nothing here runs unless it is asked for.
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

namespace {

enum { DEPTH = 40 };
uintptr_t* g_notes = 0;
size_t g_used = 0, g_cap = 0;
uintptr_t g_stack_hi = 0;
uint64_t g_lost = 0;
timer_t g_timer;
bool g_timing = false;

volatile int g_in_tick = 0;
volatile uintptr_t g_last[4];

// Where the thread was, by the registers the system saved: 0 on a machine this file
// does not know (the notes are then of no use, and nothing else depends on them).
uintptr_t pc_of(void* ctx) {
#if defined(__x86_64__)
    return (uintptr_t)((ucontext_t*)ctx)->uc_mcontext.gregs[REG_RIP];
#elif defined(__aarch64__)
    return (uintptr_t)((ucontext_t*)ctx)->uc_mcontext.pc;
#else
    (void)ctx;
    return 0;
#endif
}

void segv(int, siginfo_t* si, void* ctx) {
    char m[200];
    int n = snprintf(
        m, sizeof m,
        "jd prof: fault at %p, pc %p, in tick %d, sp %lx bp %lx hi %lx last %lx %lx\n",
        si->si_addr, (void*)pc_of(ctx), (int)g_in_tick, (unsigned long)g_last[0],
        (unsigned long)g_last[1], (unsigned long)g_stack_hi, (unsigned long)g_last[2],
        (unsigned long)g_last[3]);
    if (write(2, m, (size_t)n)) {}
    signal(SIGSEGV, SIG_DFL);
}

void tick(int, siginfo_t*, void* ctx) {
    if (g_used + DEPTH + 1 > g_cap) { g_lost++; return; }
    g_in_tick = 1;
    uintptr_t* out = g_notes + g_used;
    int n = 0;
#if defined(__x86_64__)
    ucontext_t* c = (ucontext_t*)ctx;
    uintptr_t pc = (uintptr_t)c->uc_mcontext.gregs[REG_RIP];
    uintptr_t bp = (uintptr_t)c->uc_mcontext.gregs[REG_RBP];
    uintptr_t sp = (uintptr_t)c->uc_mcontext.gregs[REG_RSP];
#elif defined(__aarch64__)
    ucontext_t* c = (ucontext_t*)ctx;
    uintptr_t pc = (uintptr_t)c->uc_mcontext.pc;
    uintptr_t bp = (uintptr_t)c->uc_mcontext.regs[29];
    uintptr_t sp = (uintptr_t)c->uc_mcontext.sp;
#else
    uintptr_t pc = 0, bp = 0, sp = 0;
#endif
    out[1 + n++] = pc;
    g_last[0] = sp; g_last[1] = bp;
    // A frame holds the caller's frame and the address to go back to. Followed only
    // while it stays inside this thread's stack and goes up.
    while (n < DEPTH && bp > sp && g_stack_hi >= 16 && bp <= g_stack_hi - 16
           && !(bp & 7)) {
        uintptr_t* f = (uintptr_t*)bp;
        g_last[2] = bp; g_last[3] = (uintptr_t)n;
        if (!f[1]) break;
        out[1 + n++] = f[1];
        if (f[0] <= bp) break;
        bp = f[0];
    }
    out[0] = (uintptr_t)n;
    g_used += (size_t)n + 1;
    g_in_tick = 0;
}

}  // namespace

extern "C" {

__attribute__((visibility("default"))) int jd_prof_start(int hz) {
    if (hz <= 0 || hz > 20000) return 1;
    if (!g_notes) {
        g_cap = (size_t)1 << 24;
        g_notes = (uintptr_t*)malloc(g_cap * sizeof(uintptr_t));
        if (!g_notes) return 1;
    }
    g_used = 0;
    g_lost = 0;
    pthread_attr_t at;
    void* lo = 0;
    size_t sz = 0;
    if (pthread_getattr_np(pthread_self(), &at) == 0) {
        pthread_attr_getstack(&at, &lo, &sz);
        pthread_attr_destroy(&at);
    }
    g_stack_hi = (uintptr_t)lo + sz;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = tick;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGPROF, &sa, 0) != 0) return 1;
    if (getenv("JADART_PROF_FAULTS")) {
        struct sigaction sv;
        memset(&sv, 0, sizeof sv);
        sv.sa_sigaction = segv;
        sv.sa_flags = SA_SIGINFO;
        sigemptyset(&sv.sa_mask);
        sigaction(SIGSEGV, &sv, 0);
    }
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_SIGNAL;
    ev.sigev_signo = SIGPROF;
    if (timer_create(CLOCK_MONOTONIC, &ev, &g_timer) != 0) return 1;
    g_timing = true;
    struct itimerspec ts;
    ts.it_interval.tv_sec = 0;
    ts.it_interval.tv_nsec = 1000000000L / hz;
    ts.it_value = ts.it_interval;
    return timer_settime(g_timer, 0, &ts, 0) != 0;
}

__attribute__((visibility("default"))) int jd_prof_dump(const char* path) {
    signal(SIGPROF, SIG_IGN);
    if (g_timing) timer_delete(g_timer);
    g_timing = false;
    FILE* f = fopen(path, "wb");
    if (!f) return 1;
    Dl_info di;
    uintptr_t head[3] = {0, (uintptr_t)g_lost, (uintptr_t)g_used};
    if (dladdr((void*)&jd_prof_start, &di)) head[0] = (uintptr_t)di.dli_fbase;
    fwrite(head, sizeof(uintptr_t), 3, f);
    fwrite(g_notes, sizeof(uintptr_t), g_used, f);
    return fclose(f) != 0;
}

}  // extern "C"
