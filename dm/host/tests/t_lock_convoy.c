// Short and long waits through the real thread SVCs (docs/reference/threads.md, "Lock convoys"): a lock that threads pass around must not cost the host's sleep and wake-up at every
// pass, a thread whose waits are long must not poll for their end, and threads that share nothing must not put each other to sleep on the host's own lock. The lock is the one FC 27's job threads contend on (main+0x1575f40), EAThread's futex without its short spin: a count of
// users over an nn::os semaphore, which is an internal critical section (svc 0x1A / 0x1B) and a condition variable (0x1C / 0x1D). Its unlock hands a contended lock to one waiter, which then
// has to wake up before anyone gets on
#include "../hle_thread.c"
#include <assert.h>
#include <unistd.h>

typedef _Atomic uint32_t word_t;
static struct { word_t users, mutex, key; int count; } lk;
static thr_t thr[6];
static _Atomic int go;
static int locks; static uint64_t work_ns; static int mixed;   // a round: locks per thread, the work under each lock and after it; mixed = the work under the lock varies from 0 to twice that
static uint64_t owned; static _Atomic int inside, clash;        // owned is counted by the lock's owner only

static int64_t svc(int num, uint64_t a, uint64_t b, uint64_t c, uint64_t d) { uint64_t r[32] = {a, b, c, d}; svc_thread(num, r); return (int64_t)r[0]; }
static uint32_t tag(void) { return cur()->handle; }
static void enter(word_t *m) {
    for (;;) {
        uint32_t v = 0;
        if (atomic_compare_exchange_strong(m, &v, tag())) return;
        if (!(v & WAITERS_BIT) && !atomic_compare_exchange_strong(m, &v, v | WAITERS_BIT)) continue;
        svc(0x1A, v & ~WAITERS_BIT, (uint64_t)m, tag(), 0);
        if ((atomic_load(m) & ~WAITERS_BIT) == tag()) return;
    }
}
static void leave(word_t *m) { uint32_t v = tag(); if (!atomic_compare_exchange_strong(m, &v, 0)) svc(0x1B, (uint64_t)m, 0, 0, 0); }
static void post(void) { enter(&lk.mutex); lk.count++; if (atomic_load(&lk.key)) svc(0x1D, (uint64_t)&lk.key, 1, 0, 0); leave(&lk.mutex); }
static void take(void) { enter(&lk.mutex); while (!lk.count) svc(0x1C, (uint64_t)&lk.mutex, (uint64_t)&lk.key, tag(), (uint64_t)-1); lk.count--; leave(&lk.mutex); }
static void lock(void) { if (atomic_fetch_add(&lk.users, 1)) take(); }
static void unlock(void) { if (atomic_fetch_sub(&lk.users, 1) > 1) post(); }

static void busy(uint64_t ns) { for (uint64_t e = now_ns() + ns; now_ns() < e; ) ; }
static uint64_t cpu_ns(void) { return clock_gettime_nsec_np(CLOCK_THREAD_CPUTIME_ID); }
static void guest(void *t) { pthread_setspecific(g_keythr, t); pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0); while (!atomic_load(&go)) usleep(50); }
static void *contender(void *arg) {
    guest(arg);
    uint32_t x = tag() * 2654435761u;
    for (int i = 0; i < locks; i++) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        lock();
        if (atomic_fetch_add(&inside, 1)) atomic_store(&clash, 1);
        owned++; busy(mixed ? x % (2 * work_ns) : work_ns);
        atomic_fetch_sub(&inside, 1);
        unlock();
        busy(work_ns);
    }
    return NULL;
}
// Three threads on three guest cores take the lock n times each: microseconds per lock
static double round_us(int n, uint64_t ns, int mix) {
    pthread_t p[3]; locks = n; work_ns = ns; mixed = mix; owned = 0; atomic_store(&go, 0);
    for (int i = 0; i < 3; i++) assert(!pthread_create(&p[i], NULL, contender, &thr[i]));
    usleep(2000); uint64_t t0 = now_ns(); atomic_store(&go, 1);
    for (int i = 0; i < 3; i++) pthread_join(p[i], NULL);
    return (now_ns() - t0) / 1e3 / (3 * n);
}

static uint32_t event[6][2];   // write and read end
static void *own_event(void *arg) {
    guest(arg);
    const uint32_t *e = event[(thr_t *)arg - thr];
    for (int i = 0; i < locks; i++) { svc(0x11, e[0], 0, 0, 0); busy(work_ns); svc(0x12, e[1], 0, 0, 0); busy(work_ns); }
    return NULL;
}
static long switches(void) { task_events_info_data_t e; mach_msg_type_number_t c = TASK_EVENTS_INFO_COUNT; assert(!task_info(mach_task_self(), TASK_EVENTS_INFO, (task_info_t)&e, &c)); return e.csw; }
// Six threads signal and clear an event of their own n times, with ns of work after each SVC: context switches per SVC, and the microseconds one takes
static double own_event_switches(int n, uint64_t ns, double *us) {
    pthread_t p[6]; locks = n; work_ns = ns; atomic_store(&go, 0);
    for (int i = 0; i < 6; i++) assert(!pthread_create(&p[i], NULL, own_event, &thr[i]));
    usleep(2000); long c0 = switches(); uint64_t t0 = now_ns(); atomic_store(&go, 1);
    for (int i = 0; i < 6; i++) pthread_join(p[i], NULL);
    *us = ((now_ns() - t0) / (2.0 * n) - ns) / 1e3;
    return (switches() - c0) / (12.0 * n);
}

static int waits; static uint64_t waiter_cpu;
static void *waiter(void *arg) { guest(arg); uint64_t c0 = cpu_ns(); for (int i = 0; i < waits; i++) take(); waiter_cpu = cpu_ns() - c0; return NULL; }
static void *poster(void *arg) { guest(arg); for (int i = 0; i < waits; i++) { busy(work_ns); post(); } return NULL; }
// One thread waits n times for another's post, which comes ns after the one before: the waiting thread's CPU microseconds per wait
static double wait_cpu_us(int n, uint64_t ns) {
    pthread_t a, b; waits = n; work_ns = ns; atomic_store(&go, 0);
    assert(!pthread_create(&a, NULL, waiter, &thr[0]) && !pthread_create(&b, NULL, poster, &thr[1]));
    usleep(2000); atomic_store(&go, 1); pthread_join(a, NULL); pthread_join(b, NULL);
    return waiter_cpu / 1e3 / n;
}

static int timeouts_ok = 1;
static void *timed(void *arg) {   // after a run of short waits: waits that nobody ends, shorter and longer than any polling
    guest(arg);
    for (int i = 0; i < waits; i++) take();
    static const int64_t len[] = {1, 3000, 15000, 100000, 3000000};
    for (int i = 0; i < 5; i++) {
        enter(&lk.mutex);
        uint64_t t0 = now_ns(); int64_t r = svc(0x1C, (uint64_t)&lk.mutex, (uint64_t)&lk.key, tag(), (uint64_t)len[i]); uint64_t el = now_ns() - t0;
        pthread_mutex_lock(&G); int clean = !cur()->wkind && !g_wait; pthread_mutex_unlock(&G);
        if (r != R_TIMEOUT || (int64_t)el < len[i] - 1000 || !clean || atomic_load(&lk.mutex) == tag()) {
            timeouts_ok = 0; printf("FAIL: a wait of %lld ns returned %#llx after %llu ns, wait list %s\n", (long long)len[i], (long long)r, (unsigned long long)el, clean ? "clean" : "not clean"); }
    }
    return NULL;
}

int main(void) {
    alarm(120);
    setvbuf(stdout, NULL, _IOLBF, 0);
    svc_thread_main_init();
    for (int i = 0; i < 6; i++) { thr_t *t = &thr[i];
        pthread_cond_init(&t->cv, NULL); pthread_cond_init(&t->pcv, NULL); t->started = 1; t->prio = 42; t->core = i % 3; t->mask = 1ull << t->core;
        pthread_mutex_lock(&G); t->handle = h_new(O_THREAD, t); t->all = g_all; g_all = t; pthread_mutex_unlock(&G);
        uint64_t r[32] = {0}; svc_thread(0x45, r); assert(!r[0]); event[i][0] = r[1]; event[i][1] = r[2]; }
    int ok = 1;

    // 2 µs of work under the lock. A pass through the host's sleep and wake-up takes about 8 µs; the best of ten rounds, so that other load on the machine does not count
    double best = 1e9; for (int i = 0; i < 10; i++) { double u = round_us(2000, 2000, 0); if (u < best) best = u; assert(owned == 6000); }
    int fast = best < 5; ok &= fast;
    printf("%s: a contended lock with 2 us of work passes on every %.2f us (at most 5)\n", fast ? "PASS" : "FAIL", best);

    // The host's lock, which every thread SVC takes for a fraction of a µs: a thread that finds it taken must not go to sleep for it. The best of four rounds again
    double e = 1e9, eu = 0; for (int i = 0; i < 4; i++) { double u, c = own_event_switches(20000, 2000, &u); if (c < e) { e = c; eu = u; } }
    int apart = e < 0.02; ok &= apart;
    printf("%s: six threads with an event each: %.3f context switches per SVC (at most 0.02), %.2f us each\n", apart ? "PASS" : "FAIL", e, eu);

    // Work of 0 to 30 µs under the lock: waits end before, at and after the point where a polling thread goes to sleep. None may get lost, and the lock has one owner at a time
    double m = round_us(4000, 15000, 1);
    int whole = owned == 12000 && !atomic_load(&clash) && !lk.count && !atomic_load(&lk.users) && !atomic_load(&lk.mutex); ok &= whole;
    printf("%s: waits of mixed lengths: %llu of 12000 locks taken, owners at one time %s, %.2f us per lock\n", whole ? "PASS" : "FAIL", (unsigned long long)owned, atomic_load(&clash) ? "several" : "one", m);

    // Waits of 300 µs: sleeping through one costs a few µs of CPU. A thread that polled at each wait would add the polling time to that
    double s = 1e9; for (int i = 0; i < 5; i++) { double u = wait_cpu_us(200, 300000); if (u < s) s = u; }
    int idle = s < 12; ok &= idle;
    printf("%s: a thread whose waits last 300 us uses %.2f us of CPU per wait (at most 12)\n", idle ? "PASS" : "FAIL", s);

    pthread_t a, b; waits = 500; work_ns = 2000; atomic_store(&go, 0);
    assert(!pthread_create(&a, NULL, timed, &thr[0]) && !pthread_create(&b, NULL, poster, &thr[1]));
    usleep(2000); atomic_store(&go, 1); pthread_join(a, NULL); pthread_join(b, NULL); ok &= timeouts_ok;
    if (timeouts_ok) printf("PASS: timed waits after short ones: the timeout's result, not early, off the wait list\n");
    return ok ? 0 : 1;
}
