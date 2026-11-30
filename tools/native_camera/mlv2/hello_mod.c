/* SMOD v2 diagnostic mods for the ILCE-7M3 Mods tab (E0807): no hooks and no firmware addresses, so
 * they are valid on any body. Every entry only appends one line to /tmp_bt/mods/hello_a7m3.log (the
 * RAM-only tmpfs the SD worker mounts) and counts its calls inside the mod's own RWX mapping.
 *
 * One ELF, three .mod files (see the packing commands below):
 *   "Hello A7M3"    ON/OFF switch:  hello_life(1) / hello_life(0)
 *   "Hello Action"  action item:    hello_action(1) on press (the core then closes the menu),
 *                                   hello_action(0) when a running item is pressed again
 *   "Hello Options" SMNU submenu:   hello_opts(1/0) on Mod Status, hello_opts_cfg(2) when an option
 *                                   changes while ON; the selected indices live at __smod_bss
 *
 *   python -m tools.research.pack_mod_v2 --elf hello_mod.elf --name "Hello A7M3" \
 *       --on hello_life --off hello_life --out HelloA7M3.mod
 *   python -m tools.research.pack_mod_v2 --elf hello_mod.elf --name "Hello Action" --action \
 *       --on hello_action --off hello_action --out HelloAction.mod
 *   python -m tools.research.pack_mod_v2 --elf hello_mod.elf --name "Hello Options" \
 *       --on hello_opts --off hello_opts --bss 8 --submenu-bss-off 0 --submenu-cfg hello_opts_cfg \
 *       --submenu-item "Greeting:0:Hi|Hello|Hey" --submenu-item "Repeat:1:1x|2x|3x" --out HelloOptions.mod
 */
#include <stdint.h>

__attribute__((section(".text.zdata"), used)) volatile uint32_t hello_calls = 0;
extern volatile uint8_t __smod_bss[] __attribute__((visibility("hidden")));

static int hello_sc3(int n, int a, int b, int c) {
    register int r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}

/* Last decimal digit without '%': gcc -Os lowers 'x % 10' to a __aeabi_idivmod call, and a SMOD v2
 * mod links without libgcc. The empty asm keeps gcc from turning the loop back into a modulo
 * (final value replacement). Callers pass submenu indices from __smod_bss (uint8_t, 0..255). */
static char hello_digit(uint32_t v) {
    while (v >= 10u) {
        v -= 10u;
        __asm__("" : "+r"(v));
    }
    return (char)('0' + v);
}

/* Append "<tag> <word>[ <a>,<b>]\n" to the log; a < 0 omits the numbers. */
static void hello_log(const char *tag, const char *word, int a, int b) {
    static const char path[] = "/tmp_bt/mods/hello_a7m3.log";
    char buf[64];
    uint32_t n = 0;
    hello_calls += 1u;
    while (*tag && n < 40u) buf[n++] = *tag++;
    buf[n++] = ' ';
    while (*word && n < 52u) buf[n++] = *word++;
    if (a >= 0) {
        buf[n++] = ' ';
        buf[n++] = hello_digit((uint32_t)a);
        buf[n++] = ',';
        buf[n++] = hello_digit((uint32_t)b);
    }
    buf[n++] = '\n';
    int fd = hello_sc3(5, (int)path, 0x441 /* O_WRONLY | O_CREAT | O_APPEND */, 0644);
    if (fd < 0) return;
    hello_sc3(4, fd, (int)buf, (int)n);
    hello_sc3(6, fd, 0, 0);
}

__attribute__((section(".text.arri_life"), used)) void hello_life(int on) {
    hello_log("HELLO_A7M3", on ? "on" : "off", -1, 0);
}

__attribute__((used)) void hello_action(int on) {
    hello_log("HELLO_ACTION", on ? "run" : "stop", -1, 0);
}

__attribute__((used)) void hello_opts(int on) {
    hello_log("HELLO_OPTS", on ? "on" : "off", __smod_bss[0], __smod_bss[1]);
}

__attribute__((used)) void hello_opts_cfg(int reason) {
    hello_log("HELLO_OPTS", reason == 2 ? "cfg" : "cfg?", __smod_bss[0], __smod_bss[1]);
}
