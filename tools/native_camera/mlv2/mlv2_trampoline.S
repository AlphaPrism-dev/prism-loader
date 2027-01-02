.syntax unified
.thumb

/* Mod Loader v2: the v1 view-hook trampolines (verbatim), default enter_selected variant.
 * Generated from tools/native_camera/mod_loader_trampoline.S. Return addresses are written as
 * viewUnified2.so offsets so package.py can record them for relocation. */
#ifdef MLV2_TARGET_ILCE6400A
#ifndef MLV2_VIEW_BASE
#define MLV2_VIEW_BASE 0x12f46000
#endif
#define HOOK_SET_ROOT_OFF  0x5af8a4
#define HOOK_REFRESH_OFF   0x5afcd0
#define HOOK_OPEN_ITEM_OFF 0x5b0294
#else
#ifndef MLV2_VIEW_BASE
#define MLV2_VIEW_BASE 0x155e6000
#endif
#ifdef MLV2_TARGET_A6100
#define HOOK_SET_ROOT_OFF  0x5acc0c
#define HOOK_REFRESH_OFF   0x5ad038
#define HOOK_OPEN_ITEM_OFF 0x5ad5fc
#elif defined(MLV2_TARGET_A7C)
#define HOOK_SET_ROOT_OFF  0x7fa2e0
#define HOOK_REFRESH_OFF   0x7fa718
#define HOOK_OPEN_ITEM_OFF 0x7facdc
#elif defined(MLV2_TARGET_A7C_203)
/* ILCE-7C FW 2.03 (E0828, a7c_layout.py FW203_HOOKS); the original bytes equal the FW 2.00 ones. */
#define HOOK_SET_ROOT_OFF  0x800bc0
#define HOOK_REFRESH_OFF   0x800ff8
#define HOOK_OPEN_ITEM_OFF 0x8015bc
#ifndef MLV2_LIBOBJ_BASE
#define MLV2_LIBOBJ_BASE   0x05d18000
#endif
#define HOOK_EV_PUSH_OFF   0x008a1894
#elif defined(MLV2_TARGET_ILCE7M3)
/* ILCE-7M3 4.04: initMenuDataForList, refresh and openLevel2Popup (E0807). */
#define HOOK_SET_ROOT_OFF  0x5828ca
#define HOOK_REFRESH_OFF   0x582a20
#define HOOK_OPEN_ITEM_OFF 0x582fd0
#elif defined(MLV2_TARGET_ILCE7RM3A)
/* ILCE-7RM3A 8.2.6.0: the same three 4.04 functions (E2768). */
#define HOOK_SET_ROOT_OFF  0x56e8aa
#define HOOK_REFRESH_OFF   0x56ea00
#define HOOK_OPEN_ITEM_OFF 0x56efb0
#elif defined(MLV2_TARGET_ZVE10)
/* ZV-E10 2.02 (E2770): initMenuDataForList, row draw and openLevel2Popup. */
#define HOOK_SET_ROOT_OFF  0x861ee8
#define HOOK_REFRESH_OFF   0x862320
#define HOOK_OPEN_ITEM_OFF 0x86292c
#elif defined(MLV2_TARGET_ILCE7RM4)
/* ILCE-7RM4 1.20 (E2600001): initMenuDataForList, row draw and openLevel2Popup, ILCE-6400 code. */
#define HOOK_SET_ROOT_OFF  0x6d7ab4
#define HOOK_REFRESH_OFF   0x6d7ef8
#define HOOK_OPEN_ITEM_OFF 0x6d84bc
#elif defined(MLV2_TARGET_ILCE7RM4A)
/* ILCE-7RM4A 1.13 (E0828): initMenuDataForList, row draw and openLevel2Popup, ILCE-6400 code. */
#define HOOK_SET_ROOT_OFF  0x6e22e4
#define HOOK_REFRESH_OFF   0x6e2728
#define HOOK_OPEN_ITEM_OFF 0x6e2cec
#else
#define HOOK_SET_ROOT_OFF  0x5ab654
#define HOOK_REFRESH_OFF   0x5aba80
#define HOOK_OPEN_ITEM_OFF 0x5ac044
#endif
#endif

.global ml_hook_set_root
.global ml_hook_refresh
.global ml_hook_open_item
.extern ml_before_set_root
.extern ml_after_refresh
.extern ml_before_enter

.thumb_func
ml_hook_set_root:
    cbz r1, 2f
    push {r0, r1, r2, lr}
    bl ml_before_set_root
    mov r3, r0
    pop {r0, r1, r2}
    ldr lr, [sp], #4
    cmp r3, #0
    it ne
    movne r1, r3
    /* Original 16 bytes at viewUnified2.so + 0x5ab654 (after push {r3, r4, r7, lr}):
     * mov r4, r0
     * add r7, sp, #0
     * cbz r1, 5ab670
     * add.w r3, r0, #99328 (0x18400)
     * add.w r3, r3, #684   (0x2ac)
     * str r1, [r3, #0]
     */
    mov r4, r0
    add r7, sp, #0
#if defined(MLV2_TARGET_ILCE7M3) || defined(MLV2_TARGET_ILCE7RM3A)
    /* 4.04: root pointer at menu + 0x181ac */
    add.w r3, r0, #0x18000
    add.w r3, r3, #0x1ac
#else
    add.w r3, r0, #99328
    add.w r3, r3, #684
#endif
    str r1, [r3, #0]
    ldr r2, 1f
    bx r2
2:
    mov r4, r0
    add r7, sp, #0
    ldr r2, 3f
    bx r2
.align 2
1:  .word MLV2_VIEW_BASE + HOOK_SET_ROOT_OFF + 0x11
3:  .word MLV2_VIEW_BASE + HOOK_SET_ROOT_OFF + 0x1d

.thumb_func
ml_orig_refresh:
    /* Original 14 bytes at viewUnified2.so + 0x5aba80:
     * stmdb sp!, {r4, r5, r6, r7, r8, r9, sl, fp, lr}
     * sub sp, #108
     * add r7, sp, #24
     * mov r4, r0
     * add.w r0, r7, #32
     */
    stmdb sp!, {r4, r5, r6, r7, r8, r9, sl, fp, lr}
#if defined(MLV2_TARGET_ILCE7M3) || defined(MLV2_TARGET_ILCE7RM3A)
    /* 4.04 frame: sub sp, #0x5c; add r7, sp, #0x10; add.w r0, r7, #0x18 */
    sub sp, #92
    add r7, sp, #16
    mov r4, r0
    add.w r0, r7, #24
#elif defined(MLV2_TARGET_ZVE10)
    /* ZV-E10 2.02 frame: sub sp, #0x74; add r7, sp, #0x18; mov r5, r0; add.w r0, r7, #0x24 */
    sub sp, #116
    add r7, sp, #24
    mov r5, r0
    add.w r0, r7, #36
#else
    sub sp, #108
    add r7, sp, #24
    mov r4, r0
    add.w r0, r7, #32
#endif
    ldr r2, 2f
    bx r2
.align 2
2:  .word MLV2_VIEW_BASE + HOOK_REFRESH_OFF + 0x0f

.thumb_func
ml_hook_refresh:
    push {r0, lr}
    bl ml_orig_refresh
    ldr r0, [sp, #0]
    bl ml_after_refresh
    add sp, #4
    pop {pc}


.thumb_func
ml_hook_open_item:
    /* Entry hook for viewUnified2.so + 0x5ac044 (menu enter_selected(menu, leaf)). */
    push {r0, r1, r2, lr}
    bl ml_before_enter
    cmp r0, #0
    blt 3f
    add sp, #12
    pop {pc}
3:
    pop {r0, r1, r2, r3}
    mov lr, r3
    /* Original 8 bytes at viewUnified2.so + 0x5ac044:
     * add.w r3, r0, #0x18400
     * add.w r3, r3, #0x2b0
     */
#if defined(MLV2_TARGET_ILCE7M3) || defined(MLV2_TARGET_ILCE7RM3A)
    /* Original 8 bytes at viewUnified2.so + 0x582fd0 (PAS_MenuListTab::openLevel2Popup):
     * push.w {r4, r5, r6, r7, r8, r9, lr}; mov r5, r1; sub sp, #0x2c */
    push.w {r4, r5, r6, r7, r8, r9, lr}
    mov r5, r1
    sub sp, #44
#else
    add.w r3, r0, #99328
    add.w r3, r3, #688
#endif
    ldr.w ip, 4f
    bx ip
.align 2
4:  .word MLV2_VIEW_BASE + HOOK_OPEN_ITEM_OFF + 0x09

#ifdef MLV2_TARGET_A7C_203
.global ml_hook_auto_boot
.global mlv2_ev_push_va
.extern ml_auto_boot

/* One-shot/retrying cold-boot trampoline for libObj.so EventManager::push (a7c_203).
 * On UI events, ml_auto_boot probes core_before_set_root(0, 1) (throttled to 1 Hz, up to
 * 30 s) until mod storage is ready, atomically restores the stock 16-byte EventManager::push
 * prologue + icache flush BEFORE starting AUTO_ON mods, and calls core_before_set_root(0, 0).
 * Then replays the original 16-byte prologue. */
.thumb_func
ml_hook_auto_boot:
    push {r0, r1, r2, r3, lr}
    ldr r0, mlv2_ev_push_va
    bl ml_auto_boot
    pop {r0, r1, r2, r3, lr}
    /* Original 16 bytes at libObj.so + 0x8a1894:
     * push.w {r4, r5, r6, r7, r8, lr}; sub sp, #16; mov r4, r0;
     * add r7, sp, #8; mov r0, r1; mov r5, r1; mov r6, r2 */
    push.w {r4, r5, r6, r7, r8, lr}
    sub sp, #16
    mov r4, r0
    add r7, sp, #8
    mov r0, r1
    mov r5, r1
    mov r6, r2
    ldr.w ip, 6f
    bx ip
.align 2
mlv2_ev_push_va: .word MLV2_LIBOBJ_BASE + HOOK_EV_PUSH_OFF
6:               .word MLV2_LIBOBJ_BASE + HOOK_EV_PUSH_OFF + 0x11
#endif
