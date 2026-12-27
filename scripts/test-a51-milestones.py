#!/usr/bin/env python3
"""Host ASan/UBSan tests for SM-A515F Milestone 1-3 driver logic (no hardware gate)."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

PROJECT = Path(__file__).resolve().parents[1]
PLATFORM = PROJECT / "platform"


def extract_func(text: str, pattern: str, label: str) -> str:
    m = re.search(pattern, text, re.S)
    if not m:
        raise RuntimeError(f"Could not extract {label}")
    return m.group(0)


def main() -> int:
    compiler = shutil.which("clang-20") or shutil.which("clang-18") or shutil.which("clang")
    if not compiler:
        raise RuntimeError("clang is required")

    gpu_path = PLATFORM / "devices/a51/drivers/gpu/hakios.a51gpu.c"
    wpa_path = PLATFORM / "devices/a51/drivers/wifi/hakios.a51wpa.c"
    wifi_path = PLATFORM / "devices/a51/drivers/wifi/hakios.a51wifi.c"
    fb_path = PLATFORM / "xnu/files/iokit/Kernel/MiniIOMobileFramebuffer.cpp"

    gpu_src = gpu_path.read_text(encoding="utf-8")
    wifi_src = wifi_path.read_text(encoding="utf-8")
    fb_src = fb_path.read_text(encoding="utf-8")

    mali_lock_region = extract_func(
        gpu_src, r"static uint64_t\nmali_lock_region\(.*?\n\}", "mali_lock_region"
    )
    rsn_has = extract_func(wifi_src, r"static bool\nrsn_has\(.*?\n\}", "rsn_has")
    a51_wpa2_ccmp = extract_func(
        wifi_src, r"static bool\na51_wpa2_ccmp\(.*?\n\}", "a51_wpa2_ccmp"
    )
    a51_build_rsn = extract_func(
        wifi_src, r"static void\na51_build_rsn\(.*?\n\}", "a51_build_rsn"
    )
    ch_helpers = extract_func(
        wifi_src,
        r"static const uint16_t svc_channels_2g\[\].*?static bool\nchannel_radar\(.*?\n\}",
        "channel helpers",
    )
    a51_build_scan_data = extract_func(
        wifi_src, r"static uint32_t\na51_build_scan_data\(.*?\n\}", "a51_build_scan_data"
    )
    nits16_to_dbv = extract_func(
        fb_src, r"static uint32_t\nnits16ToDBV\(.*?\n\}", "nits16ToDBV"
    )
    slider_table = extract_func(
        fb_src, r"static const uint32_t gSliderNits16\[33\] = \{.*?\};", "gSliderNits16"
    )
    legacy_to_nits = extract_func(
        fb_src, r"static uint32_t\nlegacyToNits16\(.*?\n\}", "legacyToNits16"
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Pull in the real standalone WPA2 state machine directly */
#include "{wpa_path}"

/* Minimal stub for struct hakios_sta_scan matching sys/hakios.sta.h */
struct hakios_sta_scan {{
    uint8_t ssid[32];
    uint8_t ssid_length;
    uint16_t frequencies[64];
    unsigned frequency_count;
}};

#define kPanelMaxNits 420
#define kBacklightMax 65536
static uint32_t gBLCurve = 1;

{mali_lock_region}

{rsn_has}

{a51_wpa2_ccmp}

{a51_build_rsn}

{ch_helpers}

{a51_build_scan_data}

{nits16_to_dbv}

{slider_table}

{legacy_to_nits}

/* ---- AES-128 Key Wrap (RFC 3394) helper to simulate AP M3 and Group M1 ---- */
static void aes_encrypt_block(const uint8_t rk[176], uint8_t b[16]) {{
    for (int i = 0; i < 16; i++) b[i] ^= rk[i];
    for (int round = 1; round <= 10; round++) {{
        uint8_t t[16];
        for (int i = 0; i < 16; i++) b[i] = sbox[b[i]];
        for (int c = 0; c < 4; c++)
            for (int r = 0; r < 4; r++)
                t[r + 4 * c] = b[r + 4 * ((c + r) % 4)];
        if (round < 10) {{
            for (int c = 0; c < 4; c++) {{
                uint8_t *s = t + 4 * c, a0 = s[0], a1 = s[1], a2 = s[2], a3 = s[3];
                s[0] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
                s[1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
                s[2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
                s[3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
            }}
        }}
        for (int i = 0; i < 16; i++) b[i] = t[i] ^ rk[16 * round + i];
    }}
}}

static void aes_wrap(const uint8_t kek[16], const uint8_t *in, size_t len, uint8_t *out) {{
    uint8_t rk[176], a[8], b[16];
    size_t n = len / 8;
    aes_tables();
    aes_expand(kek, rk);
    memset(a, 0xa6, 8);
    memcpy(out + 8, in, len);
    for (int j = 0; j <= 5; j++) {{
        for (size_t i = 1; i <= n; i++) {{
            uint64_t t = (uint64_t)n * (uint64_t)j + i;
            memcpy(b, a, 8);
            memcpy(b + 8, out + 8 * i, 8);
            aes_encrypt_block(rk, b);
            memcpy(a, b, 8);
            for (int k = 0; k < 8; k++) a[7 - k] ^= (uint8_t)(t >> (8 * k));
            memcpy(out + 8 * i, b + 8, 8);
        }}
    }}
    memcpy(out, a, 8);
}}

static size_t build_eapol(uint16_t info, uint64_t replay_cnt, const uint8_t *nonce,
    const uint8_t *rsc, const uint8_t *data, size_t data_len, const uint8_t *kck, uint8_t *out) {{
    size_t len = K_DATA + data_len;
    memset(out, 0, len);
    out[0] = 2; out[1] = 3;
    put_be16(out + 2, (uint16_t)(len - 4));
    out[4] = 2;
    put_be16(out + K_INFO, info);
    put_be16(out + K_LENGTH, 16);
    for (int i = 0; i < 8; i++) out[K_REPLAY + 7 - i] = (uint8_t)(replay_cnt >> (8 * i));
    if (nonce) memcpy(out + K_NONCE, nonce, 32);
    if (rsc) memcpy(out + K_RSC, rsc, 8);
    put_be16(out + K_DATA_LENGTH, (uint16_t)data_len);
    if (data && data_len) memcpy(out + K_DATA, data, data_len);
    if (kck) mic(kck, out, len);
    return len;
}}

static void test_mali_lock_region(void) {{
    assert(mali_lock_region(0x2000000, 0) == 0);
    /* Edge case that used to leave bit 14 unaligned: va=0x2004000, size=0x4000 */
    uint64_t r = mali_lock_region(0x2004000, 0x4000);
    uint32_t w = (uint32_t)(r & 0x3f) + 1;
    uint64_t base = r & ~0x3full;
    assert(w == 15);
    assert(base == 0x2000000);
    assert((base & ((1ull << w) - 1)) == 0);

    const uint64_t bases[] = {{ 0x2000000, 0x2001000, 0x2004000, 0x2007000, 0x2010000, 0x2030000, 0x3ffff000, 0xff000000 }};
    const uint64_t sizes[] = {{ 0x1000, 0x2000, 0x4000, 0x7000, 0x8000, 0x10000, 0x15000, 0x200000, 0x1000000 }};
    for (size_t i = 0; i < sizeof(bases)/sizeof(bases[0]); i++) {{
        for (size_t j = 0; j < sizeof(sizes)/sizeof(sizes[0]); j++) {{
            uint64_t va = bases[i], sz = sizes[j];
            uint64_t reg = mali_lock_region(va, sz);
            uint32_t width = (uint32_t)(reg & 0x3f) + 1;
            uint64_t b = reg & ~0x3full;
            assert(width >= 15 && width <= 48);
            uint64_t span = 1ull << width;
            assert((b & (span - 1)) == 0);
            assert(b <= va);
            assert(b + span >= va + sz);
        }}
    }}
}}

static void test_wpa_4way_and_gtk_rekey(void) {{
    uint8_t pmk[32], ptk[48], aa[6] = {{0xaa,0xbb,0xcc,1,2,3}}, spa[6] = {{0x02,0xa5,0x1c,0,0,1}};
    uint8_t anonce[32], snonce[32], rsn[22];
    const uint8_t group_tkip[4] = {{0x00, 0x0f, 0xac, 0x02}};
    for (int i = 0; i < 32; i++) {{ anonce[i] = (uint8_t)(0x10 + i); snonce[i] = (uint8_t)(0x80 + i); }}

    a51wpa_pmk("supersecretpass", 15, (const uint8_t *)"A51TestNet", 10, pmk);
    a51wpa_ptk(pmk, aa, spa, anonce, snonce, ptk);
    a51_build_rsn(rsn, group_tkip);
    assert(a51_wpa2_ccmp(rsn, sizeof(rsn)));

    a51wpa_t w;
    memset(&w, 0, sizeof(w));
    memcpy(w.pmk, pmk, 32); memcpy(w.aa, aa, 6); memcpy(w.spa, spa, 6);
    memcpy(w.snonce, snonce, 32); memcpy(w.rsn, rsn, sizeof(rsn)); w.rsn_length = sizeof(rsn);

    uint8_t frame[256], out[256];
    size_t out_len = 0;

    /* Group M1 before 4-way completes must be ignored */
    uint8_t bogus_g1[128];
    size_t bogus_len = build_eapol(2 | INFO_ACK | INFO_MIC | INFO_SECURE | INFO_ENCRYPTED, 1, NULL, NULL, NULL, 0, ptk, bogus_g1);
    assert(a51wpa_rx(&w, bogus_g1, bogus_len, out, &out_len) == A51WPA_IGNORED);

    /* M1 -> M2 */
    size_t m1_len = build_eapol(2 | INFO_PAIRWISE | INFO_ACK, 1, anonce, NULL, NULL, 0, NULL, frame);
    assert(a51wpa_rx(&w, frame, m1_len, out, &out_len) == A51WPA_M2);
    assert(out_len == K_DATA + sizeof(rsn));

    /* M3 with 32-byte TKIP GTK -> M4 */
    uint8_t plain_gtk[40];
    memset(plain_gtk, 0, sizeof(plain_gtk));
    plain_gtk[0] = 0xdd; plain_gtk[1] = 6 + 32;
    plain_gtk[2] = 0x00; plain_gtk[3] = 0x0f; plain_gtk[4] = 0xac; plain_gtk[5] = 0x01;
    plain_gtk[6] = 1; plain_gtk[7] = 0;
    for (int i = 0; i < 32; i++) plain_gtk[8 + i] = (uint8_t)(0x40 + i);
    uint8_t wrapped[48];
    aes_wrap(ptk + 16, plain_gtk, sizeof(plain_gtk), wrapped);
    uint8_t rsc1[8] = {{1,2,3,4,5,6,7,8}};
    size_t m3_len = build_eapol(2 | INFO_PAIRWISE | INFO_INSTALL | INFO_ACK | INFO_MIC | INFO_SECURE | INFO_ENCRYPTED,
        2, anonce, rsc1, wrapped, sizeof(wrapped), ptk, frame);
    assert(a51wpa_rx(&w, frame, m3_len, out, &out_len) == A51WPA_M4);
    assert(w.gtk_length == 32 && w.gtk_id == 1);
    assert(memcmp(w.gtk, plain_gtk + 8, 32) == 0);
    /* PMK must be wiped after M4 */
    uint8_t zeros[32] = {{0}};
    assert(memcmp(w.pmk, zeros, 32) == 0);

    /* Group Key Rekey (G1 -> G2) with new 16-byte GTK, key_id=2, replay=3 */
    uint8_t plain_g2[24];
    memset(plain_g2, 0, sizeof(plain_g2));
    plain_g2[0] = 0xdd; plain_g2[1] = 6 + 16;
    plain_g2[2] = 0x00; plain_g2[3] = 0x0f; plain_g2[4] = 0xac; plain_g2[5] = 0x01;
    plain_g2[6] = 2; plain_g2[7] = 0;
    for (int i = 0; i < 16; i++) plain_g2[8 + i] = (uint8_t)(0xa0 + i);
    uint8_t wrapped_g2[32];
    aes_wrap(ptk + 16, plain_g2, sizeof(plain_g2), wrapped_g2);
    uint8_t rsc2[8] = {{9,10,11,12,13,14,15,16}};

    /* Replayed counter (replay=2) must be ignored */
    size_t g1_old = build_eapol(2 | INFO_ACK | INFO_MIC | INFO_SECURE | INFO_ENCRYPTED,
        2, NULL, rsc2, wrapped_g2, sizeof(wrapped_g2), ptk, frame);
    assert(a51wpa_rx(&w, frame, g1_old, out, &out_len) == A51WPA_IGNORED);

    /* Forged MIC (replay=3) must be silently ignored without failing session */
    size_t g1_bad = build_eapol(2 | INFO_ACK | INFO_MIC | INFO_SECURE | INFO_ENCRYPTED,
        3, NULL, rsc2, wrapped_g2, sizeof(wrapped_g2), ptk, frame);
    frame[K_MIC] ^= 0xff;
    assert(a51wpa_rx(&w, frame, g1_bad, out, &out_len) == A51WPA_IGNORED);
    assert(w.state == 4);

    /* Valid G1 (replay=3) -> G2 */
    size_t g1_ok = build_eapol(2 | INFO_ACK | INFO_MIC | INFO_SECURE | INFO_ENCRYPTED,
        3, NULL, rsc2, wrapped_g2, sizeof(wrapped_g2), ptk, frame);
    assert(a51wpa_rx(&w, frame, g1_ok, out, &out_len) == A51WPA_G2);
    assert(out_len == K_DATA);
    assert((be16(out + K_INFO) & (INFO_PAIRWISE | INFO_ACK | INFO_MIC | INFO_SECURE)) == (INFO_MIC | INFO_SECURE));
    assert(w.gtk_length == 16 && w.gtk_id == 2);
    assert(memcmp(w.gtk, plain_g2 + 8, 16) == 0);
    assert(memcmp(w.gtk_rsc, rsc2, 8) == 0);

    /* Verify G2 reply MIC using AP's KCK */
    uint8_t verify_g2[128], saved_mic[16];
    memcpy(verify_g2, out, out_len);
    memcpy(saved_mic, out + K_MIC, 16);
    mic(ptk, verify_g2, out_len);
    assert(memcmp(verify_g2 + K_MIC, saved_mic, 16) == 0);
}}

static void test_wifi_rsn_and_scan(void) {{
    /* CCMP group + CCMP pairwise + PSK */
    uint8_t rsn_ccmp[22];
    const uint8_t g_ccmp[4] = {{0x00, 0x0f, 0xac, 4}};
    const uint8_t g_tkip[4] = {{0x00, 0x0f, 0xac, 2}};
    a51_build_rsn(rsn_ccmp, g_ccmp);
    assert(a51_wpa2_ccmp(rsn_ccmp, sizeof(rsn_ccmp)));

    /* TKIP group + CCMP pairwise + PSK (2.4 GHz mixed AP) */
    uint8_t rsn_mixed[22];
    a51_build_rsn(rsn_mixed, g_tkip);
    assert(a51_wpa2_ccmp(rsn_mixed, sizeof(rsn_mixed)));
    assert(rsn_mixed[7] == 2);

    /* MFP-required AP must still be rejected */
    uint8_t rsn_mfp[22];
    memcpy(rsn_mfp, rsn_ccmp, sizeof(rsn_mfp));
    rsn_mfp[20] = 0x40;
    assert(!a51_wpa2_ccmp(rsn_mfp, sizeof(rsn_mfp)));

    /* TKIP-only pairwise must be rejected */
    uint8_t rsn_tkip_pw[22];
    memcpy(rsn_tkip_pw, rsn_ccmp, sizeof(rsn_tkip_pw));
    rsn_tkip_pw[13] = 2;
    assert(!a51_wpa2_ccmp(rsn_tkip_pw, sizeof(rsn_tkip_pw)));

    /* Scan IE builder: passive vs active directed SSID */
    struct hakios_sta_scan scan;
    memset(&scan, 0, sizeof(scan));
    memcpy(scan.ssid, "HomeWiFi", 8);
    scan.ssid_length = 8;
    uint8_t buf[320];

    uint32_t np = a51_build_scan_data(&scan, false, buf, sizeof(buf));
    assert(np > 26 && np <= sizeof(buf));
    uint32_t list_len_p = buf[19 + 1];
    /* Every channel in passive mode must have policy 0x01 */
    for (uint32_t off = 19 + 7; off < 19 + 2 + list_len_p; off += 3) {{
        assert(buf[off + 2] == 0x01);
    }}

    uint32_t na = a51_build_scan_data(&scan, true, buf, sizeof(buf));
    assert(na > np && na <= sizeof(buf));
    uint32_t list_end = 19 + 2 + buf[19 + 1];
    int active_count = 0, passive_dfs_count = 0;
    for (uint32_t off = 19 + 7; off < list_end; off += 3) {{
        uint16_t mhz = (uint16_t)((buf[off] | (buf[off + 1] << 8)) / 2);
        uint8_t pol = buf[off + 2];
        if (mhz == 2467 || mhz == 2472 || (mhz >= 5260 && mhz <= 5700)) {{
            assert(pol == 0x01);
            passive_dfs_count++;
        }} else {{
            assert(pol == 0x00);
            active_count++;
        }}
    }}
    assert(active_count > 0 && passive_dfs_count > 0);
    /* Verify trailing Probe Request IEs: SSID(0x00), SuppRates(0x01), ExtRates(0x32) */
    assert(buf[list_end] == 0x00 && buf[list_end + 1] == 8);
    assert(memcmp(buf + list_end + 2, "HomeWiFi", 8) == 0);
    uint32_t sr = list_end + 10;
    assert(buf[sr] == 0x01 && buf[sr + 1] == 8);
    uint32_t er = sr + 10;
    assert(buf[er] == 0x32 && buf[er + 1] == 4);
    assert(er + 6 == na);

    /* Tiny buffer rejection */
    assert(a51_build_scan_data(&scan, true, buf, 10) == 0);
}}

static void test_dsim_brightness(void) {{
    assert(nits16ToDBV(0) == 4);
    assert(nits16ToDBV(420u << 16) == 1023);
    assert(nits16ToDBV(999u << 16) == 1023);
    uint32_t prev_nits = 0, prev_dbv = 0;
    for (uint32_t v = 0; v <= kBacklightMax; v++) {{
        uint32_t nits = legacyToNits16(v);
        uint32_t dbv = nits16ToDBV(nits);
        assert(nits >= prev_nits && nits <= (420u << 16));
        assert(dbv >= 4 && dbv <= 1023 && dbv >= prev_dbv);
        prev_nits = nits;
        prev_dbv = dbv;
    }}
    assert(prev_dbv == 1023);
}}

int main(void) {{
    test_mali_lock_region();
    test_wpa_4way_and_gtk_rekey();
    test_wifi_rsn_and_scan();
    test_dsim_brightness();
    puts("{{\\"passed\\": true, \\"suites\\": [\\"mali_lock_region\\", \\"wpa_4way_gtk_rekey\\", \\"wifi_rsn_active_scan\\", \\"dsim_brightness_curve\\"], \\"hardware_verified\\": false}}");
    return 0;
}}
"""

    with tempfile.TemporaryDirectory(prefix="a51-milestones-") as td:
        src_c = Path(td) / "test_milestones.c"
        bin_out = Path(td) / "test_milestones"
        src_c.write_text(harness, encoding="utf-8")
        cmd = [
            compiler,
            "-std=c11",
            "-O1",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-fno-omit-frame-pointer",
            str(src_c),
            "-o",
            str(bin_out),
        ]
        subprocess.run(cmd, check=True, timeout=60)
        proc = subprocess.run(
            [str(bin_out)],
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
            env=dict(
                os.environ,
                ASAN_OPTIONS="detect_leaks=1:abort_on_error=1",
                UBSAN_OPTIONS="halt_on_error=1",
            ),
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"test_milestones failed (rc={proc.returncode})\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
            )
        result = json.loads(proc.stdout)
        result["sources"] = {
            str(p.relative_to(PROJECT)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (gpu_path, wpa_path, wifi_path, fb_path)
        }
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
