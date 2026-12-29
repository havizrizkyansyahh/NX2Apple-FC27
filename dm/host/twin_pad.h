// Two gamepads on one USB plug (front_mac.m reads the device; this is pure, so tests/t_hid.c checks it without one). Two PS2-style pads on one cable, or an adapter with two PS2 sockets,
// are one HID device whose input report 1 is the first pad and report 2 the second ("Twin USB Gamepad", 0810:0001). GameController makes a single controller of the device, so the
// second pad never became a player; the front end reads the reports itself instead and gives each pad a player of its own.
// A report is 8 bytes: its number; the right stick's X (usage Rz) and Y (Z), the left stick's X and Y, each 0..255 with 0x80 in the middle and down positive; the hat in the low four
// bits (0 up, then clockwise in eighths, 8 and more released) with buttons 1..4 above it; buttons 5..12; a vendor byte. The buttons' order is the one these pads share (triangle, circle,
// cross, square, L2, R2, L1, R1, select, start, left and right stick), the same as SDL's controller database has for this device.
#pragma once
#include <stddef.h>
#include "pad_slots.h"

typedef struct { uint64_t buttons; int32_t lx, ly, rx, ry; } twin_state;
typedef struct { twin_state now; char name[64]; } twin_pad;   // one pad; its address is the owner of its player slot (pad_slots.h)
enum { TWIN_NOTHING, TWIN_CHANGED, TWIN_JOINED };

#define TWIN_REST 12   // a stick within this many steps of the middle is at rest (these pads' sticks do not all come back to 0x80)
static void twin_stick(uint8_t x, uint8_t y, int32_t *ox, int32_t *oy) {
    int dx = x - 0x80, dy = y - 0x80;
    if (dx * dx + dy * dy < TWIN_REST * TWIN_REST) dx = dy = 0;
    *ox = dx * DM_STICK_MAX / (dx < 0 ? 128 : 127); *oy = -(dy * DM_STICK_MAX / (dy < 0 ? 128 : 127));
}
// The pad a report belongs to (0 or 1) and its state; -1 for anything else. Buttons go by position, as front_mac.m maps every controller (right A, bottom B, top X, left Y)
static int twin_decode(const uint8_t *r, size_t n, twin_state *s) {
    static const uint32_t button[12] = {DM_BTN_X, DM_BTN_A, DM_BTN_B, DM_BTN_Y, DM_BTN_ZL, DM_BTN_ZR, DM_BTN_L, DM_BTN_R, DM_BTN_MINUS, DM_BTN_PLUS, DM_BTN_LS, DM_BTN_RS};
    static const uint32_t hat[8] = {DM_BTN_UP, DM_BTN_UP | DM_BTN_RIGHT, DM_BTN_RIGHT, DM_BTN_DOWN | DM_BTN_RIGHT, DM_BTN_DOWN, DM_BTN_DOWN | DM_BTN_LEFT, DM_BTN_LEFT, DM_BTN_UP | DM_BTN_LEFT};
    if (n < 7 || r[0] < 1 || r[0] > 2) return -1;
    memset(s, 0, sizeof *s);
    twin_stick(r[3], r[4], &s->lx, &s->ly); twin_stick(r[1], r[2], &s->rx, &s->ry);
    if ((r[5] & 15) < 8) s->buttons = hat[r[5] & 15];
    for (int b = 0, v = r[5] >> 4 | r[6] << 4; b < 12; b++) if (v >> b & 1) s->buttons |= button[b];
    return r[0] - 1;
}
// A device's two pads, at rest and without a player. product: its name (padded with spaces on the 0810:0001)
static void twin_names(twin_pad t[2], const char *product) {
    int n = (int)strlen(product); while (n && product[n - 1] == ' ') n--;
    for (int i = 0; i < 2; i++) { memset(&t[i], 0, sizeof t[i]); snprintf(t[i].name, sizeof t[i].name, "%.*s, pad %d", n < 48 ? n : 48, product, i + 1); }
}
// Takes in one report. TWIN_CHANGED: *player's state is now t[..].now; TWIN_JOINED: so is that of a pad that just became *player. A pad joins with its first button, not when the device is
// connected: an adapter reports an empty socket too, and a player without a pad would take part in the game. on = 0 (the window is not key): the state is kept, nobody joins
static int twin_input(twin_pad t[2], pad_slots *slots, const uint8_t *r, size_t n, int on, int *player) {
    twin_state s; int i = twin_decode(r, n, &s); if (i < 0) return TWIN_NOTHING;
    int same = !memcmp(&s, &t[i].now, sizeof s); uint64_t pressed = s.buttons & ~t[i].now.buttons;
    t[i].now = s;
    if (same || !on) return TWIN_NOTHING;   // the device repeats its reports 125 times a second
    int p = pad_slot_of(slots, &t[i]), joins = p < 0;
    if (joins && (!pressed || (p = pad_slot_take(slots, &t[i], t[i].name)) < 0)) return TWIN_NOTHING;
    *player = p; return joins ? TWIN_JOINED : TWIN_CHANGED;
}
