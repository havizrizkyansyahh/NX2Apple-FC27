// nn::account (hle_account.c): the hooks are looked up by their mangled names in the real swforce registrations
#include "../hle_account.c"
#include <mach-o/getsect.h>

static int checks, fails;
void hle_signal_system_event(void *g) { (void)g; }
extern const struct mach_header_64 _mh_execute_header;
#define CHECK(c, msg) do { checks++; if (!(c)) { fails++; fprintf(stderr, "FAIL: %s\n", msg); } } while (0)
static void *hook(const char *name) {
    unsigned long bytes = 0;
    const hle_force_ent *e = (const hle_force_ent *)getsectiondata(&_mh_execute_header, "__DATA", "swforce", &bytes);
    for (size_t i = 0; e && i < bytes / sizeof *e; i++) if (!strcmp(e[i].name, name)) return (void *)e[i].fn;
    CHECK(0, name); exit(1);
}
int main(void) {
    unsigned (*preselected)(UserHandle *) = hook("_ZN2nn7account22TryOpenPreselectedUserEPNS0_10UserHandleE");
    Result (*open)(UserHandle *, const Uid *) = hook("_ZN2nn7account8OpenUserEPNS0_10UserHandleERKNS0_3UidE");
    Result (*list)(int *, Uid *, int) = hook("_ZN2nn7account13ListOpenUsersEPiPNS0_3UidEi");
    Result (*id)(Uid *, const UserHandle *) = hook("_ZN2nn7account9GetUserIdEPNS0_3UidERKNS0_10UserHandleE");
    Uid me, got; int n = 0; UserHandle h;
    CHECK(list(&n, &me, 1) == RES_OK && n == 1, "one local user");
    CHECK(preselected(&h) == 1 && id(&got, &h) == RES_OK && !memcmp(&got, &me, sizeof me), "the preselected user's handle gives the local user");
    memset(&h, 0, sizeof h); CHECK(open(&h, &me) == RES_OK && id(&got, &h) == RES_OK && !memcmp(&got, &me, sizeof me), "an opened user's handle gives that user");
    // EA SPORTS FC 27 (main+0x1f670e0): a second controller joins without an account, and the game asks for the id with a handle it never filled in
    UserHandle guest = {{0x1122334455667788ull, 0x99aabbccddeeff00ull, 0x3f80000000000002ull}};
    CHECK(id(&got, &guest) == RES_OK && got.v[0] == guest.v[0] && got.v[1] == guest.v[1], "a handle nobody opened: its first 16 bytes and success, as the SDK's own GetUserId");
    printf("account: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
