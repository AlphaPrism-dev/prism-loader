/* Mod Loader v2: shared ABI between the shim (fixed cave), the core (position-independent,
 * loaded into mmap memory) and SMOD v2 mods (position-independent, loaded by the core).
 * See docs/MOD_LOADER_V2_DESIGN.md.
 */
#ifndef MLV2_H
#define MLV2_H
#include <stdint.h>

/* ---- Firmware addresses (reference layout, identity-checked by the guard) ----
 * Another process layout (QEMU) runs the same libraries at other bases. The guard relocates the
 * shim (see package.py: the shim is linked twice and every word that moves with the view base or
 * with the shim address is recorded), and the shim publishes the differences in ShimState. */
#ifdef MLV2_TARGET_ILCE6400A
#define MLV2_REF_VIEW_BASE    0x12f46000u
#define MLV2_REF_TESTCMD_BASE 0x05d74000u
#define MLV2_SET_TEXT_OFF     0x14f8dcu
#define MLV2_SET_MODE_OFF     0x155c9cu
#define MLV2_MENU_REFRESH_OFF 0x5b0360u
#define MLV2_V1_ANCHOR        0x13abfc40u
#define MLV2_REF_SHIM_ADDR    0x05d76800u
#elif defined(MLV2_TARGET_A6100)
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x150030u
#define MLV2_SET_MODE_OFF     0x1563c8u
#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + 0xb7a658u)
#define MLV2_REF_SHIM_ADDR    0x05662800u
#elif defined(MLV2_TARGET_A7C)
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x181c84u   /* GEN_Label::setTextDirect@plt (Thumb veneer) */
#define MLV2_SET_MODE_OFF     0x188b7cu   /* ux::wgtsys::Widget::setMode@plt (Thumb veneer) */
/* PAS_MenuListTab relayout(menu, arg): clears menu+0x186a8, re-lays out the list and calls the
 * hooked refresh (+0x7fa718); open_item hook + 0xcc, as on the ILCE-6400 (+0x5ac044 / +0x5ac110).
 * Without it a Focus Bracket submenu showed only "< Back" (E9209). */
#define MLV2_MENU_REFRESH_OFF 0x7fada8u
#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + 0xd9e550u)
#define MLV2_REF_SHIM_ADDR    0x05662800u
#elif defined(MLV2_TARGET_A7C_203)
/* ILCE-7C FW 2.03 (viewUnified2.so 236532d4..., E0828, a7c_layout.py FW203_*): the same body and
 * reference bases as MLV2_TARGET_A7C, only the viewUnified2.so offsets moved. */
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x1821ecu   /* GEN_Label::setTextDirect@plt (Thumb veneer) */
#define MLV2_SET_MODE_OFF     0x18910cu   /* ux::wgtsys::Widget::setMode@plt (Thumb veneer) */
/* PAS_MenuListTab relayout(menu, arg): re-lays out the list and calls the hooked refresh
 * (+0x800ff8); it is open_item hook + 0xcc, as on FW 2.00 (0x7facdc + 0xcc; E0828
 * FW203_MENU_REFRESH_OFF). */
#define MLV2_MENU_REFRESH_OFF 0x801688u
#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + 0xd9f98cu)
#define MLV2_REF_SHIM_ADDR    0x05662800u
/* Same ILCE-7C body as MLV2_TARGET_A7C: CPUs 2 and 3 are held by the camera core's kernel
 * threads (exec.coremode=1), so cacheflush stays on CPUs 0-1 (E9318). mlv2_sys.h honours this
 * define, so the shim and the core pick it up too. */
#define MLV2_FLUSH_CPU_MASK   0x3u
#elif defined(MLV2_TARGET_ILCE7M3)
/* ILCE-7M3 4.04 (viewUnified2.so f561a1e5..., E0807, ilce7m3_layout.py). Reference bases are the
 * ILCE-6400 ones; the guard and the core take the live bases from /proc/<pid>/maps. */
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x158b48u
#define MLV2_SET_MODE_OFF     0x15eff8u
#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + 0xa8df9cu)   /* end of .bss (0xa61c10 + 0x2c38c) */
#define MLV2_REF_SHIM_ADDR    0x05662800u
/* PAS_MenuListTab refresh(menu): binding 0x582660 + tab bar, page dots, rows (vtable slot at 0x8cd644). */
#define MLV2_MENU_REFRESH_OFF 0x58308cu
/* PAS_MenuListTab fields: the 4.04 object puts the same members at other offsets. */
#define MLV2_MENU_TAB         0x1d4u    /* current tab, 1-based (ILCE-6400: 0x1f0) */
#define MLV2_MENU_PAGE        0x1d8u    /* current page, 1-based (0x1f4) */
#define MLV2_MENU_ROW         0x1dcu    /* highlighted row, 0-based (0x1f8) */
#define MLV2_MENU_TITLE       0x542cu   /* tab title GEN_Label (0x5470) */
#define MLV2_MENU_ROWS        0x9298u   /* 6 PAS_BtnPopup rows (0x9350) */
#define MLV2_MENU_ROW_STRIDE  0x10a8u   /* (0x1118) */
#define MLV2_ROW_LABEL        0x7a8u    /* item name GEN_Label (0x7c8) */
#define MLV2_ROW_VALUE        0xb18u    /* value GEN_Label (0xb60) */
#define MLV2_MENU_TABBAR_ICON 0x960u    /* GEN_Icon before tab box 0 (0x97c) */
#elif defined(MLV2_TARGET_ILCE7RM3A)
/* ILCE-7RM3A 8.2.6.0, 37161_01.2021032401 (viewUnified2.so e2ebab96..., E2768, ilce7rm3a_layout.py): the
 * ILCE-7M3 4.04 PAS_MenuListTab code and members at other offsets. ILCE-6400 reference bases. */
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x153f44u   /* GEN_Label::setTextDirect@plt (Thumb veneer) */
#define MLV2_SET_MODE_OFF     0x15a2b8u   /* ux::wgtsys::Widget::setMode@plt (Thumb veneer) */
#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + 0xab7a2cu)   /* end of .bss (0xa48c58 + 0x6edd4) */
#define MLV2_REF_SHIM_ADDR    0x05662800u
/* PAS_MenuListTab refresh(menu): vtable slot 107 (word at 0x8bccc4), the slot of 0x5ac110 on the ILCE-6400. */
#define MLV2_MENU_REFRESH_OFF 0x56f06cu
#define MLV2_MENU_TAB         0x1d4u
#define MLV2_MENU_PAGE        0x1d8u
#define MLV2_MENU_ROW         0x1dcu
#define MLV2_MENU_TITLE       0x542cu
#define MLV2_MENU_ROWS        0x9298u
#define MLV2_MENU_ROW_STRIDE  0x10a8u
#define MLV2_ROW_LABEL        0x7a8u
#define MLV2_ROW_VALUE        0xb18u
#define MLV2_MENU_TABBAR_ICON 0x960u
#elif defined(MLV2_TARGET_ZVE10)
/* ZV-E10 2.02, build 8.2.7.6 (viewUnified2.so bdf0690f..., E2770, zve10_layout.py). Reference bases
 * are the ILCE-6400 ones; the guard and the core take the live bases from /proc/<pid>/maps. The
 * PAS_MenuListTab and PAS_BtnPopup members are the ILCE-6400 ones (default block below). */
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x1871d0u   /* GEN_Label::setTextDirect@plt (Thumb veneer) */
#define MLV2_SET_MODE_OFF     0x18e248u   /* ux::wgtsys::Widget::setMode@plt (Thumb veneer) */
/* PAS_MenuListTab refresh(menu): binding 0x861bbc + tab bar, page dots, rows 0x862320 (vtable word 0xc09fd8). */
#define MLV2_MENU_REFRESH_OFF 0x8629f8u
#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + 0xe4fb10u)   /* end of .bss (0xda7230 + 0xa88e0) */
#define MLV2_REF_SHIM_ADDR    0x05662800u
#elif defined(MLV2_TARGET_ILCE7RM4)
/* ILCE-7RM4 1.20, build 39110_04.2020071501 (viewUnified2.so 62a1c219..., E2600001, ilce7rm4_layout.py):
 * the ILCE-6400 PAS_MenuListTab code; the hooked functions are instruction-identical to the ILCE-6400
 * 2.00 ones and the PAS_MenuListTab / PAS_BtnPopup members are the ILCE-6400 ones (default block below).
 * ILCE-6400 reference bases; the guard and the core take the live bases from /proc/<pid>/maps. */
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x1751a8u   /* GEN_Label::setTextDirect@plt (Thumb veneer) */
#define MLV2_SET_MODE_OFF     0x17be2cu   /* ux::wgtsys::Widget::setMode@plt (Thumb veneer) */
/* PAS_MenuListTab refresh(menu): open_item hook + 0xcc as on the ILCE-6400; calls the row draw 0x6d7ef8. */
#define MLV2_MENU_REFRESH_OFF 0x6d8588u
#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + 0xc2fdc8u)   /* end of .bss (0xba7820 + 0x885a8) */
#define MLV2_REF_SHIM_ADDR    0x05662800u
#elif defined(MLV2_TARGET_ILCE7RM4A)
/* ILCE-7RM4A 1.13, build 39103_07.2026013101 (viewUnified2.so d838dd8d..., E0828, ilce7rm4a_layout.py):
 * the ILCE-6400 PAS_MenuListTab code; the hooked functions are instruction-identical to the ILCE-6400
 * 2.00 ones and the PAS_MenuListTab / PAS_BtnPopup members are the ILCE-6400 ones (default block below).
 * ILCE-6400 reference bases; the guard and the core take the live bases from /proc/<pid>/maps. */
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x175e30u   /* GEN_Label::setTextDirect@plt (Thumb veneer) */
#define MLV2_SET_MODE_OFF     0x17cb0cu   /* ux::wgtsys::Widget::setMode@plt (Thumb veneer) */
/* PAS_MenuListTab refresh(menu): open_item hook + 0xcc as on the ILCE-6400; calls the row draw 0x6e2728. */
#define MLV2_MENU_REFRESH_OFF 0x6e2db8u
#define MLV2_V1_ANCHOR        (MLV2_REF_VIEW_BASE + 0xc3691cu)   /* end of .bss (0xbae308 + 0x88614) */
#define MLV2_REF_SHIM_ADDR    0x05662800u
#else
#define MLV2_REF_VIEW_BASE    0x155e6000u
#define MLV2_REF_TESTCMD_BASE 0x05660000u
#define MLV2_SET_TEXT_OFF     0x14f6d0u
#define MLV2_SET_MODE_OFF     0x155a68u
#define MLV2_MENU_REFRESH_OFF 0x5ac110u
#define MLV2_V1_ANCHOR        0x1615ec40u   /* v1 anchor {magic, state}; also used by the tab icon */
#define MLV2_REF_SHIM_ADDR    0x05662800u
#endif
#ifndef MLV2_VIEW_BASE
#define MLV2_VIEW_BASE        MLV2_REF_VIEW_BASE
#endif
/* PAS_MenuListTab fields (E0517/E0518 ILCE-6400 layout unless the target overrides them). */
#ifndef MLV2_MENU_TAB
#define MLV2_MENU_TAB         0x1f0u
#define MLV2_MENU_PAGE        0x1f4u
#define MLV2_MENU_ROW         0x1f8u
#define MLV2_MENU_TITLE       0x5470u
#define MLV2_MENU_ROWS        0x9350u
#define MLV2_MENU_ROW_STRIDE  0x1118u
#define MLV2_ROW_LABEL        0x7c8u
#define MLV2_ROW_VALUE        0xb60u
#define MLV2_MENU_TABBAR_ICON 0x97cu
#endif
/* Targets without a callable menu refresh redraw the Mods rows themselves. */
#if defined(MLV2_TARGET_A6100)
#define MLV2_NO_MENU_REFRESH  1
#endif
#define MLV2_SET_TEXT         (MLV2_VIEW_BASE + MLV2_SET_TEXT_OFF + 1u)
#define MLV2_SET_MODE         (MLV2_VIEW_BASE + MLV2_SET_MODE_OFF + 1u)
#ifndef MLV2_NO_MENU_REFRESH
#define MLV2_MENU_REFRESH     (MLV2_VIEW_BASE + MLV2_MENU_REFRESH_OFF + 1u)
#endif
#define MLV2_V1_MAGIC         0x444f4d53u   /* "SMOD" */
#define MLV2_V1_STATE_BYTES   8192u         /* tab icon cache lives at state + 8180 */

/* ---- Shim ---- */
#ifndef MLV2_SHIM_ADDR
#define MLV2_SHIM_ADDR        MLV2_REF_SHIM_ADDR   /* /usr/lib/libtestcmd.so RX zero tail (>0x2790 EOF), 2048 bytes */
#endif
#define MLV2_SHIM_CAP         2048u
#define MLV2_SHIM_SLOT        MLV2_SHIM_ADDR  /* first word of the shim: ShimState pointer */
#define MLV2_CORE_PATH        "/tmp_bt/mlv2/core.bin"
#define MLV2_SD_MANAGED       "/tmp_bt/mlv2/sd-managed"
#define MLV2_SD_DISABLED      "/tmp_bt/mlv2/sd-disabled"
#define MLV2_SD_STOPPED       "/tmp_bt/mlv2/sd-stopped"
/* Reload request: one mod file name (no directory). The core consumes it on the UI thread. */
#define MLV2_RELOAD_REQ       "/tmp_bt/mlv2/reload"
#define MLV2_RELOAD_RESULT    "/tmp_bt/mlv2/reload.result"

/* ---- Core image file ---- */
#define MLV2_CORE_MAGIC       0x52434c4du   /* "MLCR" */
#define MLV2_CORE_VERSION     2u
#define MLV2_CORE_MAX         (64u * 1024u)
typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t code_size;      /* bytes following this header */
    uint32_t fnv1a_32;       /* of the code bytes */
    uint32_t init_off;       /* Thumb entry offset (bit 0 set) of core_init(ShimState *) */
} MlCoreHeader;

/* ---- State owned by the shim (one mmap page, never freed) ---- */
#define MLV2_SHIM_MAGIC       0x4853324du   /* "M2SH" */
typedef struct ShimState {
    uint32_t magic;
    uint32_t core_fnv;                     /* fnv of the core currently in use (0 = none) */
    uint32_t core_base;                    /* mmap base of the current core (old cores stay mapped) */
    uint32_t core_loads;                   /* number of successful core loads */
    void    *ctx;                          /* core context (versioned, survives core upgrades) */
    uint32_t (*before_set_root)(uint32_t menu, uint32_t root);
    void     (*after_refresh)(uint32_t menu);
    int      (*before_enter)(uint32_t menu, uint32_t leaf);
    /* Layout ABI 1 (zero in states created by older shims): runtime base - reference base. */
    uint32_t layout_magic;                 /* MLV2_LAYOUT_MAGIC */
    uint32_t view_bias;                    /* viewUnified2.so */
    uint32_t testcmd_bias;                 /* libtestcmd.so (the shim cave) */
    /* UI extension ABI 1 (zero in states created by older cores; ShimState is a full 4 KiB page). */
    uint32_t ui_api_magic;                 /* MLV2_UI_API_MAGIC */
    void    *ui_api;                       /* MlUiApi * published by core_init */
} ShimState;
#define MLV2_LAYOUT_MAGIC     0x3159414cu   /* "LAY1" */
#define MLV2_UI_API_MAGIC     0x31304955u   /* "UI01" */
#define MLV2_UI_API_VER       1u

/* ---- SMOD file formats ---- */
#define SMOD_MAGIC            0x444f4d53u   /* "SMOD" */
#define SMOD_MAX_HOOKS        8u
#define SMOD_MAX_PATCH        16u
#define SMOD_V1_FLAG_STATE_INIT 1u
#define SMOD_V1_FLAG_LIFECYCLE  2u

/* v1 header (68 bytes) and hook record (40 bytes): fixed-address mods. */
typedef struct __attribute__((packed)) {
    uint32_t magic, version, flags;
    char     name[32];
    uint32_t code_addr, code_size, state_addr, state_size, hook_count, fnv1a_32;
} SmodV1Header;
typedef struct __attribute__((packed)) {
    uint32_t target_addr, patch_size;
    uint8_t  orig_bytes[SMOD_MAX_PATCH];
    uint8_t  hook_bytes[SMOD_MAX_PATCH];
} SmodV1Hook;

/* v2 header (68 bytes) and hook record (40 bytes): position-independent mods.
 * Code follows the hooks; bss_size zero bytes follow the code in the same RWX mapping.
 * on_off / off_off are Thumb entry offsets (bit 0 set) or 0 for "none".
 * Hook: the core copies tmpl into the target. If fixup_off < patch_size - 3, the 32-bit word
 * at tmpl[fixup_off] is an offset into the mod and is replaced by (base + offset). */
#define SMOD_V2_NO_FIXUP      0xffu
/* flags bit 2: a relocation table follows the code in the file (not loaded):
 *   u32 "RLC1", u16 nlib, u16 nrel,
 *   nlib x { u32 ref_lo, ref_hi; char name[24] }      reference-layout ranges by library file name
 *   nrel x u32 (code offset | lib << 24)              32-bit words that hold reference addresses
 *   u32 fnv1a_32 of the table bytes before it.
 * The core adds (runtime base - reference base) of the named library, taken from /proc/self/maps
 * (base = first mapping at file offset 0), to each listed word after the code hash check, and to
 * every hook target that falls inside a listed range. A library that is not mapped refuses the mod. */
#define SMOD_V2_FLAG_RELOC    4u
/* flags bit 3: switch ON automatically the first time the core lists the file (once per
 * appearance; a user OFF sticks until the file is removed and added again). */
#define SMOD_V2_FLAG_AUTO_ON  8u
/* flags bit 4: command item instead of an ON/OFF switch. The Mods row shows no ON/OFF value
 * (empty while idle, "Active" while running). Pressing an idle item switches it ON and, when ON
 * succeeded, posts the MENU key so the menu closes to the shooting screen. Pressing a running item
 * switches it OFF and keeps the menu open. When combined with SMOD_V2_FLAG_AUTO_ON, first
 * appearance switches the mod ON silently by calling on(2) without posting KEY_MENU_EVENT. */
#define SMOD_V2_FLAG_ACTION   16u
/* flags bit 5: a nested submenu table follows the code (and RLC1 if SMOD_V2_FLAG_RELOC is set):
 *   SmodSubmenuHeader (12 bytes): u32 "SMNU", u8 item_count, u8 bss_cfg_off, u16 reserved,
 *                                 u32 cfg_call_off (Thumb offset called with reason=2 on live edit, or 0)
 *   item_count x SmodSubmenuItem (136 bytes)
 *   u32 fnv1a_32 of (header + items).
 * Pressing the mod in Mods opens its submenu (< Back, Mod Status, and item_count option rows).
 * Selected indices (uint8_t[item_count]) are written at (__smod_bss + bss_cfg_off) before hooks
 * and on() run, and updated in place (calling cfg_call_off(2) when non-zero) if edited while ON. */
#define SMOD_V2_FLAG_SUBMENU      32u
#define SMOD_SUBMENU_MAGIC        0x554e4d53u   /* "SMNU" */
#define SMOD_SUBMENU_MAX_ITEMS    8u
#define SMOD_SUBMENU_MAX_OPTS     6u
#define SMOD_SUBMENU_FLAG_RADIO      1u         /* Flat vertical radio list packed across sub_items chunks */
#define SMOD_SUBMENU_FLAG_AUTO_CLOSE 2u         /* Post KEY_MENU_EVENT on radio pick (1-tap return to Live View) */
#define SMOD_SUBMENU_ITEM_TOGGLE     1u         /* Item reserved[0] tag: trailing normal toggle row in a radio list */
/* flags bit 6: a multi-target descriptor table ("TGT1") follows the code (and RLC1/SMNU if set):
 *   SmodTargetHeader (16 bytes) + target_count x (SmodTargetEntry + hooks + word_patches) + fnv1a_32.
 * Each entry carries (oril_b8, oril_bc), library-relative hooks, and optional 32-bit word patches
 * applied after the code FNV check. Requires SmodV2Header.hook_count == 0.
 * SmodTargetHeader.aux_off (formerly reserved) is the offset from the TGT1 start of an optional
 * aux appendix immediately after the table fnv1a_32: u32 count, count u32 expected ORIL header
 * words at +0x48 (0 = don't care), u32 fnv1a_32 of the appendix words before it. It disambiguates
 * entries sharing (oril_b8, oril_bc) -- ILCE-6100 1.00 and ILCE-6400 8.2.6.0 share those words but
 * differ at +0x48 (E9106). Loaders built before aux support ignore the appendix (first ORIL match
 * wins, the pre-aux behaviour); aux-aware loaders require an exact aux match where aux != 0. */
#define SMOD_V2_FLAG_TARGETS      64u
#define SMOD_TARGET_MAGIC         0x31544754u   /* "TGT1" */
#define SMOD_MAX_TARGETS          16u
#define SMOD_MAX_TARGET_PATCHES   8u
#define SMOD_TARGET_NO_BSS        0xffffffffu
/* flags bit 7: mutual-exclusion group trailer ("EXC1", 12 bytes) follows all other trailers:
 *   SmodExclTrailer: u32 "EXC1", u8 group (1..255), u8 reserved[3], u32 fnv1a_32 of first 8 bytes.
 * Enabling a mod with group != 0 automatically switches OFF any currently enabled mod in the same group. */
#define SMOD_V2_FLAG_EXCL         128u
#define SMOD_EXCL_MAGIC           0x31435845u   /* "EXC1" */
#define SMOD_RELOC_MAGIC      0x31434c52u   /* "RLC1" */
#define SMOD_RELOC_MAX_LIBS   8u
#define SMOD_RELOC_MAX        1024u
typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  item_count, bss_cfg_off;
    uint16_t flags;          /* 0 = standard cycling rows; SMOD_SUBMENU_FLAG_* bits for radio list */
    uint32_t cfg_call_off;
} SmodSubmenuHeader;
typedef struct __attribute__((packed)) {
    uint8_t  opt_count, default_val, reserved[2];
    char     label[24];
    char     opts[SMOD_SUBMENU_MAX_OPTS][18];
} SmodSubmenuItem;
typedef struct __attribute__((packed)) {
    uint32_t ref_lo, ref_hi;
    char     name[24];
} SmodRelocLib;
typedef struct __attribute__((packed)) {
    uint32_t magic, version, flags;
    char     name[32];
    uint32_t code_size, fnv1a_32, bss_size, on_off, off_off, hook_count;
} SmodV2Header;
typedef struct __attribute__((packed)) {
    uint32_t target_addr;
    uint8_t  patch_size, fixup_off, pad[2];
    uint8_t  orig_bytes[SMOD_MAX_PATCH];
    uint8_t  tmpl[SMOD_MAX_PATCH];
} SmodV2Hook;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t target_count, flags;
    uint32_t bss_idx_off, aux_off;   /* aux_off: TGT1-relative aux appendix offset, 0 = none */
} SmodTargetHeader;
typedef struct __attribute__((packed)) {
    uint32_t oril_b8, oril_bc;
    uint8_t  hook_count, patch_count;
    uint16_t reserved;
} SmodTargetEntry;
typedef struct __attribute__((packed)) {
    char     lib_name[24];
    uint32_t lib_off;
    uint8_t  patch_size, fixup_off;
    uint16_t reserved;
    uint8_t  orig_bytes[SMOD_MAX_PATCH];
    uint8_t  tmpl[SMOD_MAX_PATCH];
} SmodTargetHook;
typedef struct __attribute__((packed)) {
    uint32_t code_off;
    char     lib_name[24];
    uint32_t value;
} SmodTargetWord;
typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint8_t  group;
    uint8_t  reserved[3];
    uint32_t fnv1a_32;
} SmodExclTrailer;

_Static_assert(sizeof(SmodV1Header) == 68 && sizeof(SmodV2Header) == 68, "SMOD header size");
_Static_assert(sizeof(SmodV1Hook) == 40 && sizeof(SmodV2Hook) == 40, "SMOD hook size");
_Static_assert(sizeof(SmodSubmenuHeader) == 12 && sizeof(SmodSubmenuItem) == 136, "SMNU layout");
_Static_assert(sizeof(SmodTargetHeader) == 16 && sizeof(SmodTargetEntry) == 12, "TGT1 header size");
_Static_assert(sizeof(SmodTargetHook) == 64 && sizeof(SmodTargetWord) == 32, "TGT1 record size");
_Static_assert(sizeof(SmodExclTrailer) == 12, "EXC1 trailer size");

/* ---- UI extension ABI (ModsUI overlay <-> mlv2 core) ---- */
typedef struct {
    char     name[32];
    char     folder[24];
    char     status_text[20];
    uint8_t  enabled;
    uint8_t  invalid;
    uint8_t  stale;
    uint8_t  flags;
    uint8_t  sub_count;
    uint8_t  is_action;
    uint8_t  has_off;
    uint8_t  pad;
    uint8_t  sub_vals[SMOD_SUBMENU_MAX_ITEMS];
    SmodSubmenuItem sub_items[SMOD_SUBMENU_MAX_ITEMS];
} MlUiModInfo;

typedef struct {
    uint32_t magic;
    uint32_t version;
    volatile uint32_t on_mods_tab;      /* 1 while Sony's menu is on tab 7 (Mods) */
    volatile uint32_t enter_seq;        /* incremented each time tab 7 is entered or refreshed */
    volatile uint32_t menu_ptr;         /* current PAS_MenuListTab * */
    volatile uint32_t ui_active;        /* set to 1 by ModsUI while it owns the area below tab bar */
    volatile uint32_t mod_count;
    volatile uint32_t folder_count;
    char     folder_names[4][24];
    int  (*get_mod)(uint32_t idx, MlUiModInfo *out);
    int  (*toggle_mod)(uint32_t idx);
    int  (*set_sub_val)(uint32_t idx, uint32_t sub_idx, uint8_t val);
    int  (*post_menu_key)(void);
    void (*force_stock_refresh)(void);
} MlUiApi;

#endif
