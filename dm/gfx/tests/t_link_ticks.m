// The display link's ticks at 60 and 30 fps on screens of other rates: the production range, then the production callback called by hand at the target times of such a screen's
// refreshes. No GPU, window or game files. "DM_LINK_VTICK=0 ./t_link_ticks off" checks that the switch leaves the rate to the system.
#include "../nvn/nvn_mtl.m"
@interface Refresh : NSObject
@property CFTimeInterval targetPresentationTimestamp;
@end
@implementation Refresh
@end
int test_screen_hz;   // front_screen_max_fps (t_link_ticks_screen.c)
void *front_metal_layer(void) { return NULL; }
module_t *module_of(const void *p) { (void)p; return NULL; }
module_t g_mod[MAX_MOD]; int g_nmod;
void svc_thread_dump(void) {}
uint64_t now_ns(void) { return bp_now(); }
static int checks, failed;
#define CHECK(ok, ...) do { int pass = !!(ok); checks++; failed += !pass; printf(__VA_ARGS__); printf(": %s\n", pass ? "PASS" : "FAIL"); } while (0)
static NvMetalDisplayLinkDelegate *g_delegate;
static double g_t = 1000;   // the last refresh's target time; it only grows, as the callback keeps its clock between the cases
static int refresh(double after) {   // one callback of the link that many seconds after the last one; 1 = it counted as a tick (the present queue is empty: nothing is presented)
    uint64_t n = g_link_tick_n; Refresh *u = [Refresh new]; u.targetPresentationTimestamp = g_t += after;
    [g_delegate metalDisplayLink:(CAMetalDisplayLink *)(id)u needsUpdate:(CAMetalDisplayLinkUpdate *)u];
    return g_link_tick_n != n;
}
typedef struct { int ticks, near, far; } spacing;   // ticks counted; the fewest and the most refreshes from one to the next
static spacing refreshes(double hz, double seconds) {   // a link that calls back on every refresh of a screen at hz, from a tick on
    spacing s = {0, 1 << 30, 0}; int since = 0;
    refresh(5);   // far enough from the case before: its clock starts again here
    for (long i = 0, n = lround(hz * seconds); i < n; i++) {
        since++; if (!refresh(1 / hz)) continue;
        s.ticks++; if (since < s.near) s.near = since; if (since > s.far) s.far = since; since = 0;
    }
    return s;
}
static CAFrameRateRange range_on(int hz, int mode) { test_screen_hz = hz; return link_range(mode); }
static int is(CAFrameRateRange r, float lo, float hi, float want) { return r.minimum == lo && r.maximum == hi && r.preferred == want; }
// Asked for 60 Hz on a 120 Hz screen, macOS called back only 30 times a second in fullscreen: a frame reached the screen 25 ms after its callback, and the next callback waited for that past
// the 60 Hz tick in between. A link at the screen's own rate loses none
static void multiples(void) {
    static const struct { int hz, mode, fps, each; } c[] = {{120, 1, 60, 2}, {120, 3, 30, 4}, {240, 1, 60, 4}, {60, 3, 30, 2}};
    for (unsigned i = 0; i < sizeof c / sizeof c[0]; i++) {
        CAFrameRateRange r = range_on(c[i].hz, c[i].mode);
        CHECK(is(r, c[i].fps, c[i].hz, c[i].hz), "%d fps on a %d Hz screen: the link is asked for every refresh (%.0f-%.0f, preferred %.0f)", c[i].fps, c[i].hz, r.minimum, r.maximum, r.preferred);
        spacing s = refreshes(c[i].hz, 10);
        CHECK(s.ticks == 10 * c[i].fps && s.near == c[i].each && s.far == c[i].each, "%d fps on a %d Hz screen: a tick every %d refreshes (%d in 10 s, %d to %d refreshes apart)", c[i].fps, c[i].hz, c[i].each, s.ticks, s.near, s.far);
    }
}
static void off_nominal(void) {   // no screen runs at exactly its nominal rate: the clock has to follow it, or it falls between two refreshes now and then
    range_on(120, 1);
    static const double hz[] = {119.88, 120.0005};
    for (unsigned i = 0; i < 2; i++) {
        spacing s = refreshes(hz[i], 3600);
        CHECK(s.near == 2 && s.far == 2, "a \"120 Hz\" screen at %.4f Hz: still every second refresh after an hour (%d to %d apart)", hz[i], s.near, s.far);
    }
    spacing s = refreshes(80, 10);   // a ProMotion screen may call back at another rate of the range (60-120)
    CHECK(abs(s.ticks - 600) <= 1, "callbacks at 80 Hz on a 120 Hz screen: 60 ticks a second (%d in 10 s)", s.ticks);
    s = refreshes(60, 10); CHECK(s.ticks == 600, "callbacks at 60 Hz on a 120 Hz screen: every one is a tick (%d in 10 s)", s.ticks);
}
static void late_refresh(void) {
    range_on(120, 1); refreshes(120, 1);
    while (!refresh(1. / 120)) {}   // a tick, then a callback that comes three refreshes later instead of two
    CHECK(refresh(3. / 120), "a callback one refresh late is a tick at once");
    CHECK(refresh(1. / 120) && !refresh(1. / 120) && refresh(1. / 120), "the ticks after a late one are back on the clock: no time is lost");
}
static void others(void) {   // as before
    CHECK(is(range_on(60, 1), 60, 60, 60) && refreshes(60, 10).ticks == 600, "60 fps on a 60 Hz screen: every callback is a tick");
    CHECK(is(range_on(0, 1), 60, 60, 60) && refreshes(60, 10).ticks == 600, "60 fps on a screen of unknown rate (iOS): the range is 60 Hz, every callback is a tick");
    CHECK(is(range_on(0, 3), 30, 30, 30) && refreshes(30, 10).ticks == 300, "30 fps on a screen of unknown rate (iOS): the range is 30 Hz, every callback is a tick");
    CHECK(is(range_on(120, 2), 60, 120, 120) && refreshes(120, 10).ticks == 1200, "the 120 Hz mode on a 120 Hz screen: every callback is a tick");
    static const int hz[] = {144, 165};
    for (unsigned i = 0; i < 2; i++) {
        CAFrameRateRange r = range_on(hz[i], 1); spacing s = refreshes(hz[i], 10);
        CHECK(is(r, 60, hz[i], hz[i]) && abs(s.ticks - 600) <= 1 && s.near == 2 && s.far == 3, "60 fps on a %d Hz screen: 60 ticks a second on the nearest refreshes (%d in 10 s, %d to %d apart)", hz[i], s.ticks, s.near, s.far);
    }
}
int main(int argc, char **argv) { @autoreleasepool {
    alarm(60); setbuf(stdout, NULL); g_delegate = [NvMetalDisplayLinkDelegate new];
    if (argc == 2 && !strcmp(argv[1], "off")) CHECK(is(range_on(120, 1), 60, 60, 60) && refreshes(60, 10).ticks == 600, "DM_LINK_VTICK=0 on a 120 Hz screen: the system's own 60 Hz, every callback is a tick");
    else if (argc == 1) { multiples(); off_nominal(); late_refresh(); others(); }
    else return 2;
    printf("link ticks: %d checks, %d failed\n", checks, failed); return failed != 0;
} }
