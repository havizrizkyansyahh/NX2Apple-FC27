// Players and controllers (GitHub issue #74): the Mac front end's slot assignment (pad_slots.h) and the npads hle_hid.c reports for each player, docked and handheld, with the
// game's supported npad ids; no controller, window or guest exists in this test (the hid take-overs are called directly, events are recorded by the stubs)
#include <time.h>
static int hid_clock_gettime(clockid_t clock, struct timespec *ts);
#define clock_gettime hid_clock_gettime
#include "../hle_hid.c"
#undef clock_gettime
#include "../pad_slots.h"
#include "../twin_pad.h"

static int checks, fails, g_mode = 1, g_signals;
static void *g_signalled;
static time_t rumble_second = 1;
static int hid_clock_gettime(clockid_t clock, struct timespec *ts) { (void)clock; *ts = (struct timespec){.tv_sec = rumble_second}; return 0; }
#define CHECK(c, msg) do { checks++; if (!(c)) { fails++; fprintf(stderr, "FAIL: %s (line %d)\n", msg, __LINE__); } } while (0)
int dm_opmode(void) { return g_mode; }
uint64_t guest_ns(void) { return 1000000000ull; }
uint64_t now_ns(void) { return 1000000000ull; }
uint64_t dm_guest_frame(void) { return 0; }
void dm_touch_set(const dm_touch *t, int n) { (void)t; (void)n; }
int touch_fill_n(void *out, int max, uint64_t now) { (void)out; (void)max; (void)now; return 0; }
int gesture_fill(void *out, int n, uint64_t now) { (void)out; (void)n; (void)now; return 0; }
void dm_gfx_shot_at(long frame, const char *path) { (void)frame; (void)path; }
void hle_bind_system_event(void *g, int autoclear) { (void)g; (void)autoclear; }
void hle_signal_system_event(void *g) { g_signalled = g; g_signals++; }
int hle_signal_bound_system_event(void *g) { g_signalled = g; g_signals++; return 1; }
void dm_gfx_texlist(int target) { (void)target; }
void dm_gfx_texraw(uint64_t serial, const char *path) { (void)serial; (void)path; }
void dm_ctl_peek(uint64_t a, int n) { (void)a; (void)n; }
void dm_ctl_poke(uint64_t a, const char *hex) { (void)a; (void)hex; }
void dm_ctl_watch(const char *e) { (void)e; }
void dm_ctl_memdump(uint64_t a, uint64_t n, const char *path) { (void)a; (void)n; (void)path; }
void dm_ctl_cvar_i32(uint64_t off, int32_t v) { (void)off; (void)v; }
void dm_ctl_cvar_f32(uint64_t off, float v) { (void)off; (void)v; }
void dm_gfx_texdump_next(const char *path) { (void)path; }
void dm_gfx_passdump_next(long n) { (void)n; }

static uint64_t buttons_of(uint32_t id, uint32_t style) { NpadState s; fill(&s, id, style); return s.attributes ? s.buttons & 0xffff : 0; }
static int32_t lx_of(uint32_t id) { NpadState s; fill(&s, id, STYLE_FULLKEY); return s.lx; }
static void ids(const uint32_t *v, uint64_t n) { h_hid_SetIds(v, n); }

static void t_slots(void) {
    pad_slots s; memset(&s, 0, sizeof s);
    static char a, b, c, d, b2, kbd;   // controllers stand in as distinct addresses
    CHECK(pad_slot_take(&s, &a, "Xbox Wireless Controller") == 0, "the first controller is player 1");
    CHECK(pad_slot_take(&s, &b, "DualSense Wireless Controller") == 1, "the second controller is player 2");
    CHECK(pad_slot_take(&s, &a, "Xbox Wireless Controller") == 0, "taking again keeps the slot");
    CHECK(pad_slot_mask(&s) == 0x3, "two slots held");
    CHECK(pad_slot_free(&s, &b) == 1 && pad_slot_of(&s, &b) < 0, "a disconnected controller frees its slot");
    CHECK(pad_slot_take(&s, &c, "Pro Controller") == 2, "another controller does not take the slot kept for the one that went away");
    CHECK(pad_slot_take(&s, &b2, "DualSense Wireless Controller") == 1, "the same controller reconnected gets its player back");
    CHECK(pad_slot_free(&s, &a) == 0, "player 1's controller goes away");
    CHECK(pad_slot_take(&s, &d, "8BitDo") == 0, "a new controller fills player 1 first");
    CHECK(pad_slot_free(&s, &d) == 0 && pad_slot_take(&s, &a, "Xbox Wireless Controller") == 0, "player 1's slot goes back to its name before any other");
    static char many[DM_PLAYERS];
    for (int i = 0; i < DM_PLAYERS - 3; i++) CHECK(pad_slot_take(&s, &many[i], "Pro Controller") == 3 + i, "the lowest unused slot");
    CHECK(pad_slot_mask(&s) == (1u << DM_PLAYERS) - 1, "every slot held");
    CHECK(pad_slot_take(&s, &many[DM_PLAYERS - 3], "Pro Controller") == -1, "a ninth controller gets no player");
    CHECK(pad_slot_take(&s, NULL, "x") == -1 && pad_slot_free(&s, NULL) == -1, "no owner, no slot");
    memset(&s, 0, sizeof s);   // DM_KBD_PLAYER=own: the keyboard holds player 1 for good
    CHECK(pad_slot_take(&s, &kbd, "keyboard") == 0 && pad_slot_take(&s, &a, "Xbox Wireless Controller") == 1, "with the keyboard on its own the first controller is player 2");
}

// Two gamepads on one plug (twin_pad.h): the reports of a "Twin USB Gamepad" (0810:0001), as captured from two pads on one cable
static twin_state twin_of(const uint8_t r[8]) { twin_state s; memset(&s, 0xff, sizeof s); CHECK(twin_decode(r, 8, &s) >= 0, "a pad's report"); return s; }
#define REPORT(...) ((const uint8_t[8]){__VA_ARGS__})
static void t_twin_decode(void) {
    twin_state s;
    CHECK(twin_decode(REPORT(1, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0), 8, &s) == 0 && !s.buttons && !s.lx && !s.ly && !s.rx && !s.ry, "report 1 is the first pad, at rest");
    CHECK(twin_decode(REPORT(2, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0), 8, &s) == 1, "report 2 is the second pad");
    CHECK(twin_decode(REPORT(0, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0), 8, &s) == -1 && twin_decode(REPORT(3, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0), 8, &s) == -1, "another report is no pad");
    CHECK(twin_decode(REPORT(1, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0), 6, &s) == -1 && twin_decode(NULL, 0, &s) == -1, "a short report is ignored");
    // Buttons 1..12 by position, as the front end maps a GameController pad: triangle X, circle A, cross B, square Y, then L2 R2 L1 R1, select, start and the stick presses
    static const uint64_t want[12] = {DM_BTN_X, DM_BTN_A, DM_BTN_B, DM_BTN_Y, DM_BTN_ZL, DM_BTN_ZR, DM_BTN_L, DM_BTN_R, DM_BTN_MINUS, DM_BTN_PLUS, DM_BTN_LS, DM_BTN_RS};
    for (int b = 0; b < 12; b++) {
        uint8_t r[8] = {1, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0}; if (b < 4) r[5] |= (uint8_t)(0x10 << b); else r[6] = (uint8_t)(1 << (b - 4));
        CHECK(twin_of(r).buttons == want[b], "each button on its own");
    }
    static const uint64_t hat[8] = {DM_BTN_UP, DM_BTN_UP | DM_BTN_RIGHT, DM_BTN_RIGHT, DM_BTN_DOWN | DM_BTN_RIGHT, DM_BTN_DOWN, DM_BTN_DOWN | DM_BTN_LEFT, DM_BTN_LEFT, DM_BTN_UP | DM_BTN_LEFT};
    for (int h = 0; h < 16; h++) CHECK(twin_of(REPORT(2, 0x80, 0x80, 0x80, 0x80, (uint8_t)h, 0, 0)).buttons == (h < 8 ? hat[h] : 0), "the D-pad's eight directions, released above");
    CHECK(twin_of(REPORT(1, 0x80, 0x80, 0x80, 0x80, 0x42, 0x20, 0xff)).buttons == (DM_BTN_RIGHT | DM_BTN_B | DM_BTN_PLUS), "several at once; the vendor byte is no button");
    // Sticks: byte 3 / 4 the left one, 1 / 2 the right one; the device's down is positive, the game's up is
    s = twin_of(REPORT(1, 0x80, 0x80, 0xff, 0x00, 0x0f, 0, 0)); CHECK(s.lx == DM_STICK_MAX && s.ly == DM_STICK_MAX && !s.rx && !s.ry, "left stick up and right");
    s = twin_of(REPORT(1, 0x80, 0x80, 0x00, 0xff, 0x0f, 0, 0)); CHECK(s.lx == -DM_STICK_MAX && s.ly == -DM_STICK_MAX, "left stick down and left");
    s = twin_of(REPORT(2, 0xff, 0x00, 0x80, 0x80, 0x0f, 0, 0)); CHECK(s.rx == DM_STICK_MAX && s.ry == DM_STICK_MAX && !s.lx && !s.ly, "right stick up and right");
    s = twin_of(REPORT(1, 0x80, 0x80, 0xc0, 0x80, 0x0f, 0, 0)); CHECK(s.lx > DM_STICK_MAX * 45 / 100 && s.lx < DM_STICK_MAX * 55 / 100 && !s.ly, "half way is half way");
    s = twin_of(REPORT(1, 0x88, 0x7a, 0x7b, 0x86, 0x0f, 0, 0)); CHECK(!s.lx && !s.ly && !s.rx && !s.ry, "a stick resting a few steps off the middle is at rest");
    s = twin_of(REPORT(1, 0x80, 0x80, 0xff, 0x84, 0x0f, 0, 0)); CHECK(s.lx == DM_STICK_MAX && s.ly < 0 && s.ly > -DM_STICK_MAX / 16, "a deflected stick keeps its small part");
}
static void t_twin_players(void) {
    pad_slots s; memset(&s, 0, sizeof s); twin_pad t[2]; int p = -2; static char gc, kbd;
    twin_names(t, "Twin USB Gamepad      ");
    CHECK(!strcmp(t[0].name, "Twin USB Gamepad, pad 1") && !strcmp(t[1].name, "Twin USB Gamepad, pad 2"), "each pad has a name of its own");
    #define SEND(on, ...) twin_input(t, &s, REPORT(__VA_ARGS__), 8, on, &p)
    CHECK(SEND(1, 1, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0) == TWIN_NOTHING && SEND(1, 2, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0) == TWIN_NOTHING && !pad_slot_mask(&s), "pads at rest are no players");
    CHECK(SEND(1, 2, 0x80, 0x80, 0x00, 0x00, 0x0f, 0, 0) == TWIN_NOTHING && !pad_slot_mask(&s), "nor is an empty socket that reports a tilted stick");
    CHECK(SEND(1, 2, 0x80, 0x80, 0x80, 0x80, 0x4f, 0, 0) == TWIN_JOINED && p == 0, "the first pad to press a button is player 1, whichever it is");
    CHECK(SEND(1, 2, 0x80, 0x80, 0x80, 0x80, 0x4f, 0, 0) == TWIN_NOTHING, "the same report again changes nothing");
    CHECK(SEND(1, 1, 0x80, 0x80, 0x80, 0x80, 0x2f, 0, 0) == TWIN_JOINED && p == 1 && pad_slot_mask(&s) == 3, "the other one is player 2");
    CHECK(SEND(1, 1, 0x80, 0x80, 0xff, 0x80, 0x0f, 0, 0) == TWIN_CHANGED && p == 1 && t[0].now.lx == DM_STICK_MAX && !t[0].now.buttons, "then each change is its player's");
    CHECK(SEND(1, 2, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0) == TWIN_CHANGED && p == 0 && !t[1].now.buttons, "a release too");
    CHECK(SEND(0, 1, 0x80, 0x80, 0x80, 0x80, 0x1f, 0, 0) == TWIN_NOTHING && t[0].now.buttons == DM_BTN_X && !t[0].now.lx, "out of focus the state is kept, nothing is sent");
    CHECK(twin_input(t, &s, REPORT(7, 0, 0, 0, 0, 0, 0, 0), 8, 1, &p) == TWIN_NOTHING, "another report does nothing");
    CHECK(pad_slot_free(&s, &t[0]) == 1 && pad_slot_free(&s, &t[1]) == 0, "unplugged");
    twin_names(t, "Twin USB Gamepad      ");
    CHECK(SEND(1, 1, 0x80, 0x80, 0x80, 0x80, 0x4f, 0, 0) == TWIN_JOINED && p == 1, "plugged in again a pad gets its player back");
    memset(&s, 0, sizeof s); twin_names(t, "x"); pad_slot_take(&s, &gc, "Xbox Wireless Controller");
    CHECK(SEND(0, 1, 0x80, 0x80, 0x80, 0x80, 0x4f, 0, 0) == TWIN_NOTHING && pad_slot_mask(&s) == 1, "out of focus nobody joins");
    CHECK(SEND(1, 1, 0x80, 0x80, 0x80, 0x80, 0x2f, 0, 0) == TWIN_JOINED && p == 1 && SEND(1, 2, 0x80, 0x80, 0x80, 0x80, 0x4f, 0, 0) == TWIN_JOINED && p == 2, "beside another controller they are the next players");
    memset(&s, 0, sizeof s); twin_names(t, "x"); pad_slot_take(&s, &kbd, "keyboard");
    CHECK(SEND(1, 1, 0x80, 0x80, 0x80, 0x80, 0x4f, 0, 0) == TWIN_JOINED && p == 1, "with the keyboard as player 1 the first pad is player 2");
    memset(&s, 0, sizeof s); twin_names(t, "x"); static char many[DM_PLAYERS]; for (int i = 0; i < DM_PLAYERS; i++) pad_slot_take(&s, &many[i], "Pro Controller");
    CHECK(SEND(1, 1, 0x80, 0x80, 0x80, 0x80, 0x4f, 0, 0) == TWIN_NOTHING, "with every player taken a pad is not used");
    pad_slot_free(&s, &many[3]);
    CHECK(SEND(1, 1, 0x80, 0x80, 0x80, 0x80, 0x0f, 0, 0) == TWIN_NOTHING && SEND(1, 1, 0x80, 0x80, 0x80, 0x80, 0x4f, 0, 0) == TWIN_JOINED && p == 3, "until one leaves");
    #undef SEND
}

static void t_npads(void) {
    // One player (the keyboard, or one controller): as before, everything is player 1 on No1 docked
    g_mode = 1; dm_pad_players(0);
    CHECK(h_hid_GetStyle(&(uint32_t){0}) == STYLE_FULLKEY && h_hid_GetStyle(&(uint32_t){1}) == 0 && h_hid_GetStyle(&(uint32_t){NPAD_HANDHELD}) == 0, "one player: No1 only");
    CHECK(dm_player_npad(0) == 0 && dm_player_npad(1) == 1 && dm_player_npad(7) == 7, "player n on No n docked");
    dm_input_set(DM_BTN_X, 100, 0, 0, 0); dm_pad_set(DM_BTN_A, -200, 0, 0, 0);
    CHECK(buttons_of(0, STYLE_FULLKEY) == (DM_BTN_X | DM_BTN_A) && lx_of(0) == -200, "keyboard and player 1's controller are ORed, the stick deflected more wins");
    dm_input_set(0, 0, 0, 0, 0); dm_pad_set(0, 0, 0, 0, 0); buttons_of(0, STYLE_FULLKEY);

    // Two controllers: player 2 on No2 with its own input, the style event of No2 signalled
    static uint8_t ev1[0x40];
    h_hid_BindStyleEv(&(uint32_t){1}, ev1, 0);
    CHECK(g_signals == 0, "no signal on binding an npad with no controller");
    dm_pad_players(0x3);
    CHECK(g_signals == 1 && g_signalled == ev1, "No2's style event signalled when player 2's controller connects");
    CHECK(h_hid_GetStyle(&(uint32_t){1}) == STYLE_FULLKEY, "player 2 is a full-key controller on No2");
    dm_pad_set_player(1, DM_BTN_B, 300, 0, 0, 0); dm_pad_set(DM_BTN_Y, 0, 0, 0, 0);
    CHECK(buttons_of(1, STYLE_FULLKEY) == DM_BTN_B && lx_of(1) == 300, "player 2 reads its own controller");
    CHECK(buttons_of(0, STYLE_FULLKEY) == DM_BTN_Y && lx_of(0) == 0, "player 1 does not see player 2");
    CHECK(buttons_of(1, STYLE_HANDHELD) == 0, "player 2 is not a handheld controller");
    CHECK(h_hid_Led(&(uint32_t){0}) == 0x1 && h_hid_Led(&(uint32_t){1}) == 0x3 && h_hid_Led(&(uint32_t){7}) == 0x6, "player LED patterns");
    int32_t info[2]; int8_t arg[8] = {1, 4};
    CHECK(h_hid_ShowCtrl(info, arg) == RES_OK && info[0] == 2 && info[1] == 0, "the controller applet reports two players, player 1 selected");
    arg[1] = 1; h_hid_ShowCtrl(info, arg);
    CHECK(info[0] == 1, "the applet's count is capped at the game's maximum");
    CHECK(six_connected(0x0100 | 0) && !six_connected(0x0200 | 0), "player 2 has a six-axis sensor, No3 none");

    // A one-player game ({No1, Handheld}): player 2's controller plays as player 1, No2 reads as not connected
    g_signals = 0; ids((const uint32_t[]){0, NPAD_HANDHELD}, 2);
    CHECK(g_signals == 1 && g_signalled == ev1, "No2's style event signalled when the game stops supporting it");
    CHECK(h_hid_GetStyle(&(uint32_t){1}) == 0 && buttons_of(1, STYLE_FULLKEY) == 0, "No2 not reported");
    CHECK(buttons_of(0, STYLE_FULLKEY) == (DM_BTN_Y | DM_BTN_B) && lx_of(0) == 300, "player 2's controller feeds player 1");
    h_hid_ShowCtrl(info, NULL);
    CHECK(info[0] == 1, "the applet reports one player");

    // A four-player game: a fifth controller is not used, nor merged into player 1
    ids((const uint32_t[]){0, 1, 2, 3, NPAD_HANDHELD}, 5);
    dm_pad_players(0x1f); dm_pad_set_player(4, DM_BTN_ZR, 0, 0, 0, 0);
    CHECK(h_hid_GetStyle(&(uint32_t){3}) == STYLE_FULLKEY && h_hid_GetStyle(&(uint32_t){4}) == 0, "players 1..4 reported, player 5 not");
    CHECK(!(buttons_of(0, STYLE_FULLKEY) & DM_BTN_ZR), "player 5 does not feed player 1 in a game for four");
    h_hid_ShowCtrl(info, NULL);
    CHECK(info[0] == 4, "the applet reports four players");

    // Player 2 goes away: No2 disconnected, its input released
    dm_pad_players(0x1);
    CHECK(h_hid_GetStyle(&(uint32_t){1}) == 0 && atomic_load(&g_pad_btn[1]) == 0, "a disconnected player's npad and input are cleared");

    // Handheld mode: player 1 on Handheld, player 2 on No2 (No1 stays empty)
    g_mode = 0; dm_pad_players(0x3); dm_pad_set_player(1, DM_BTN_L, 0, 0, 0, 0);
    CHECK(dm_player_npad(0) == NPAD_HANDHELD && dm_player_npad(1) == 1, "handheld: player 1 on Handheld, player 2 on No2");
    CHECK(h_hid_GetStyle(&(uint32_t){NPAD_HANDHELD}) == STYLE_HANDHELD && h_hid_GetStyle(&(uint32_t){0}) == 0 && h_hid_GetStyle(&(uint32_t){1}) == STYLE_FULLKEY, "handheld styles");
    CHECK(buttons_of(NPAD_HANDHELD, STYLE_HANDHELD) == DM_BTN_Y && buttons_of(1, STYLE_FULLKEY) == DM_BTN_L, "handheld: each player its own input");
    h_hid_ShowCtrl(info, NULL);
    CHECK(info[0] == 2 && info[1] == NPAD_HANDHELD, "handheld: the applet selects the handheld controller");
}

static dm_haptic_state vibration[DM_PLAYERS];
static int vibration_calls;
static void vibration_sink(dm_haptic_state s) { vibration[s.player] = s; vibration_calls++; }
static void t_vibration(void) {
    uint32_t h[2] = {0}, id = 0, info[2];
    dm_vibration v = {0.25, 160, 0.5, 320}, got;
    g_mode = 1; ids((uint32_t[]){0, 1, NPAD_HANDHELD}, 3); dm_pad_players(3);
    CHECK(!h_hid_VibPermit() && !h_hid_VibHandles(h, 2, &id, STYLE_FULLKEY), "no sink: no vibration devices");
    dm_haptics_init(vibration_sink, 1);
    CHECK(!h_hid_VibPermit() && h_hid_VibHandles(h, 2, &id, STYLE_FULLKEY) == 2,
          "startup handles do not wait for a routed haptics output");
    h_hid_SendVib(&h[0], &v);
    CHECK(dm_haptics_actual(0, 0).amplitude_low == 0, "a value before routing is not retained");
    dm_haptics_route(0, 1); dm_haptics_route(1, 1);
    h_hid_SendVib(&h[0], &v);
    CHECK(!memcmp(&vibration[0].motor[0], &v, sizeof v), "cached startup handles reach an output routed later");
    CHECK(h_hid_VibPermit() && h_hid_VibHandles(h, 2, &id, STYLE_FULLKEY) == 2, "two vibration motors available");
    CHECK(h[0] == 3 && h[1] == 0x10003, "SDK vibration handle bytes: style 3, npad 0, motors 0 and 1");
    CHECK(!h_hid_VibHandles(h, 2, &id, STYLE_HANDHELD), "wrong controller style gets no motors");
    CHECK(!h_hid_VibHandles(h, 2, &(uint32_t){2}, STYLE_FULLKEY), "disconnected player gets no motors");
    CHECK(h_hid_VibHandles(h, 1, &id, STYLE_FULLKEY) == 1, "handle count respects caller capacity");
    h_hid_SendVib(&h[0], &v); h_hid_VibActual(&got, &h[0]);
    CHECK(!memcmp(&got, &v, sizeof v) && vibration[1].motor[0].amplitude_low == 0, "game value is retained for the addressed player only");
    h_hid_VibInfo(info, &h[1]); CHECK(info[0] == 1 && info[1] == 2, "right motor is a right LRA");
    uint32_t invalid[] = {0, 0x20003, 0x1000003, 0x203};
    vibration_calls = 0;
    for (unsigned i = 0; i < sizeof invalid / sizeof *invalid; i++) h_hid_SendVib(&invalid[i], &v);
    CHECK(!vibration_calls, "invalid style, motor, reserved byte and disconnected player are ignored");
    dm_vibration pair[] = {{0.1, 160, 0, 320}, {0.6, 160, 0, 320}};
    h_hid_SendVibs(h, pair, 2);
    CHECK(vibration_calls == 1 && vibration[0].motor[0].amplitude_low == 0.1f && vibration[0].motor[1].amplitude_low == 0.6f, "HID batch publishes one complete pair");
    h_hid_InitVib(&h[0]);
    CHECK(dm_haptics_actual(0, 0).amplitude_low == 0 && dm_haptics_actual(0, 1).amplitude_low == 0.6f, "initializing one motor leaves its partner intact");
    ids((uint32_t[]){0, NPAD_HANDHELD}, 2);
    h_hid_SendVib(&h[0], &v);
    CHECK(dm_haptics_actual(1, 0).amplitude_low == 0.25f, "one-player rumble reaches controllers whose input is merged into player 1");
    dm_haptics_route(0, 0);
    CHECK(h_hid_VibHandles(h, 2, &id, STYLE_FULLKEY) == 2, "merged controller supplies rumble when player 1 has no physical output");
    g_mode = 0; id = NPAD_HANDHELD;
    CHECK(h_hid_VibHandles(h, 2, &id, STYLE_HANDHELD) == 2 && h[0] == 0x2004 && h[1] == 0x12004, "handheld SDK vibration handles");
    CHECK(!vib_targets(3), "old docked handle is not valid in handheld mode");
    dm_haptics_route(1, 0);
    CHECK(!h_hid_VibPermit(), "disconnecting the last output disables vibration");
    dm_haptics_init(vibration_sink, 0); dm_haptics_route(0, 1);
    CHECK(!h_hid_VibPermit() && !h_hid_VibHandles(h, 2, &id, STYLE_HANDHELD), "rumble disabled: no vibration devices");
}

static void *vibration_sender(void *arg) {
    (void)arg;
    const uint32_t handles[] = {3, 0};
    const dm_vibration values[] = {{0.25, 160, 0, 320}, {0.8, 160, 0, 320}};
    for (int i = 0; i < 1000; i++) h_hid_SendVibs(handles, values, 2);
    return NULL;
}
static void t_rumble_log(void) {
    g_mode = 1; ids((uint32_t[]){0}, 1); dm_pad_players(1);
    dm_haptics_init(vibration_sink, 1); dm_haptics_route(0, 1);
    FILE *capture = tmpfile(); int saved = dup(STDERR_FILENO);
    CHECK(capture && saved >= 0, "capture rumble diagnostics");
    if (!capture || saved < 0) {
        if (capture) fclose(capture);
        if (saved >= 0) close(saved);
        unsetenv("DM_RUMBLE_LOG"); return;
    }
    fflush(stderr); int redirected = dup2(fileno(capture), STDERR_FILENO);
    CHECK(redirected >= 0, "redirect rumble diagnostics");
    if (redirected >= 0) {
        // Start a reporting interval, then send a batch with one routed and one invalid handle.
        rumble_second++;
        h_hid_SendVib(&(uint32_t){3}, &(dm_vibration){0, 160, 0, 320});
        rumble_second++;
        vibration_sender(NULL);
        rumble_second++;
        h_hid_SendVib(&(uint32_t){3}, &(dm_vibration){0, 160, 0, 320});
        fflush(stderr); dup2(saved, STDERR_FILENO);
        rewind(capture); char log[1024]; size_t n = fread(log, 1, sizeof log - 1, capture); log[n] = 0;
        CHECK(strstr(log, "2 values sent, 1 with no output, peak amplitude 0.80") != NULL,
              "a mixed batch counts unroutable values individually");
        CHECK(strstr(log, "1999 values sent, 999 with no output, peak amplitude 0.80") != NULL,
              "diagnostic totals reset once per second and retain the interval peak");
    }
    close(saved); fclose(capture);
    // Game threads may send independently; ThreadSanitizer also covers the logger's shared totals.
    pthread_t threads[4]; int started = 0;
    for (int i = 0; i < 4; i++) {
        int rc = pthread_create(&threads[started], NULL, vibration_sender, NULL);
        CHECK(!rc, "start concurrent vibration sender"); if (!rc) started++;
    }
    for (int i = 0; i < started; i++) pthread_join(threads[i], NULL);
    unsetenv("DM_RUMBLE_LOG");
}

int main(void) {
    CHECK(setenv("DM_RUMBLE_LOG", "1", 1) == 0, "enable rumble diagnostics");
    t_slots(); t_twin_decode(); t_twin_players();
    t_npads();
    t_vibration();
    t_rumble_log();
    printf("hid players: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
