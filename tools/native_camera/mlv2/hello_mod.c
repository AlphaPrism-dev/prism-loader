/* SMOD v2 diagnostic mod "Hello A7M3" (E0807): no hooks and no firmware addresses, so it is valid on
 * any body. ON and OFF append one line to /tmp_bt/mods/hello_a7m3.log (the RAM-only tmpfs the SD
 * worker mounts) and count the calls in the mod's own RWX mapping. Nothing else is touched.
 *
 * Build (position-independent, linked at 0 like mod_v2.ld), then:
 *   python -m tools.research.pack_mod_v2 --elf hello_mod.elf --name "Hello A7M3" \
 *       --on hello_life --off hello_life --out HelloA7M3.mod
 */
#include <stdint.h>

__attribute__((section(".text.zdata"), used)) volatile uint32_t hello_calls = 0;

static int hello_sc3(int n, int a, int b, int c) {
    register int r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r7) : "memory");
    return r0;
}

__attribute__((section(".text.arri_life"), used)) void hello_life(int on) {
    static const char path[] = "/tmp_bt/mods/hello_a7m3.log";
    static const char msg_on[] = "HELLO_A7M3 on\n";
    static const char msg_off[] = "HELLO_A7M3 off\n";
    hello_calls += 1u;
    int fd = hello_sc3(5, (int)path, 0x441 /* O_WRONLY | O_CREAT | O_APPEND */, 0644);
    if (fd < 0) return;
    if (on) hello_sc3(4, fd, (int)msg_on, (int)sizeof(msg_on) - 1);
    else hello_sc3(4, fd, (int)msg_off, (int)sizeof(msg_off) - 1);
    hello_sc3(6, fd, 0, 0);
}
