#!/usr/bin/env python3
"""
Unified build & verification script for smsfwd (ZX297520V3 ARMv7l soft-float C++17 + BearSSL).

Usage:
    python build.py          # Build BearSSL, run PC unit tests, build & verify ARM binary
    python build.py test     # Build & run PC host unit tests only
    python build.py arm      # Build & verify ARM static binary only
    python build.py clean    # Clean build directory
"""

import bisect
import concurrent.futures
import glob
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zlib

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(ROOT_DIR, "src")
TEST_DIR = os.path.join(ROOT_DIR, "tests")
BUILD_DIR = os.path.join(ROOT_DIR, "build")
ARM_BUILD_DIR = os.path.join(BUILD_DIR, "arm")
HOST_BUILD_DIR = os.path.join(BUILD_DIR, "host")
BEAR_OBJ_DIR = os.path.join(ARM_BUILD_DIR, "bear_obj")

ARM_RAW_LIMIT_BYTES = 250 * 1024
ARM_JFFS2_LIMIT_BYTES = 160 * 1024

FORBIDDEN_SYMBOLS = ("getrandom", "getentropy", "arc4random", "random_device")
VFP_MNEMONIC_RE = re.compile(
    r"\b(vmov|vldr|vstr|vpush|vpop|vadd|vsub|vmul|vdiv|vcvt|vcmp|vmrs|vmsr|"
    r"vld[1-4]|vst[1-4]|vmla|vmls|vneg|vabs|vsqrt|vdup|veor|vorr|vand)\b",
    re.IGNORECASE,
)


def load_local_toolchain_hints() -> dict:
    hint_file = os.path.join(ROOT_DIR, ".toolchain.local.json")
    if os.path.isfile(hint_file):
        with open(hint_file, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def find_zig() -> str:
    env_zig = os.environ.get("ZIG_EXE")
    if env_zig and os.path.isfile(env_zig):
        return env_zig
    hints = load_local_toolchain_hints()
    hint_zig = hints.get("zig_exe", "")
    if hint_zig and os.path.isfile(hint_zig):
        return hint_zig
    in_path = shutil.which("zig")
    if in_path:
        return in_path
    raise RuntimeError(
        "zig compiler not found; add zig to PATH, set ZIG_EXE, or configure .toolchain.local.json"
    )


def find_bearssl() -> str:
    env_bear = os.environ.get("BEARSSL_DIR")
    if env_bear and os.path.isdir(os.path.join(env_bear, "inc")):
        return env_bear
    hints = load_local_toolchain_hints()
    hint_bear = hints.get("bearssl_dir", "")
    if hint_bear and os.path.isdir(os.path.join(hint_bear, "inc")):
        return os.path.abspath(hint_bear)
    candidates = [
        os.path.join(ROOT_DIR, "third_party", "bearssl-0.6"),
        os.path.join(ROOT_DIR, "..", "third_party", "bearssl-0.6"),
    ]
    for c in candidates:
        if os.path.isdir(os.path.join(c, "inc")):
            return os.path.abspath(c)
    raise RuntimeError(
        "BearSSL 0.6 source directory not found; set BEARSSL_DIR, place under third_party/bearssl-0.6, "
        "or configure .toolchain.local.json"
    )


def run(cmd, **kwargs):
    res = subprocess.run(cmd, **kwargs)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed (rc={res.returncode}): {' '.join(cmd)}")
    return res


def build_bearssl_arm(zig: str, bear_dir: str) -> str:
    os.makedirs(BEAR_OBJ_DIR, exist_ok=True)
    lib_path = os.path.join(ARM_BUILD_DIR, "libbearssl.a")
    if os.path.isfile(lib_path):
        print(f"[BearSSL] Reusing cached {lib_path} ({os.path.getsize(lib_path)} bytes)")
        return lib_path

    srcs = sorted(glob.glob(os.path.join(bear_dir, "src", "**", "*.c"), recursive=True))
    if not srcs:
        raise RuntimeError(f"No BearSSL C sources found under {bear_dir}/src")
    print(f"[BearSSL] Compiling {len(srcs)} files for ARM soft-float (BR_USE_URANDOM=1)...")

    inc_dir = os.path.join(bear_dir, "inc")
    src_root = os.path.join(bear_dir, "src")

    def compile_one(src_path: str) -> str:
        rel = os.path.relpath(src_path, src_root).replace(os.sep, "_")
        obj_path = os.path.join(BEAR_OBJ_DIR, rel + ".o")
        cmd = [
            zig, "cc",
            "-target", "arm-linux-musleabi", "-mcpu=baseline",
            "-Os", "-ffunction-sections", "-fdata-sections",
            "-DBR_USE_URANDOM=1", "-DBR_USE_GETENTROPY=0",
            f"-I{inc_dir}", f"-I{src_root}",
            "-c", src_path, "-o", obj_path,
        ]
        run(cmd)
        return obj_path

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        objs = list(ex.map(compile_one, srcs))

    run([zig, "ar", "rcs", lib_path] + objs)
    print(f"[BearSSL] Built {lib_path} ({os.path.getsize(lib_path)} bytes)")
    return lib_path


def parse_elf32_le(path: str):
    """Minimal zero-dependency ELF32 little-endian parser for .symtab and .text."""
    with open(path, "rb") as f:
        data = f.read()

    if data[:4] != b"\x7fELF":
        raise RuntimeError(f"{path}: not an ELF file")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class != 1 or ei_data != 1:
        raise RuntimeError(f"{path}: expected ELF32 little-endian (got class={ei_class}, data={ei_data})")

    (
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags,
        e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
    ) = struct.unpack_from("<HHIIIIIHHHHHH", data, 16)

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIIIIIIIII", data, off)
        sections.append({
            "sh_name": sh[0], "sh_type": sh[1], "sh_flags": sh[2],
            "sh_addr": sh[3], "sh_offset": sh[4], "sh_size": sh[5],
            "sh_link": sh[6], "sh_info": sh[7], "sh_addralign": sh[8],
            "sh_entsize": sh[9],
        })

    shstr = sections[e_shstrndx]
    shstr_data = data[shstr["sh_offset"]:shstr["sh_offset"] + shstr["sh_size"]]

    def cstr(blob: bytes, idx: int) -> str:
        end = blob.find(b"\x00", idx)
        if end < 0:
            end = len(blob)
        return blob[idx:end].decode("utf-8", errors="replace")

    sec_by_name = {}
    for s in sections:
        name = cstr(shstr_data, s["sh_name"])
        s["name"] = name
        sec_by_name[name] = s

    symbols = []
    symtab = sec_by_name.get(".symtab")
    if symtab and symtab["sh_entsize"] == 16:
        strtab = sections[symtab["sh_link"]]
        str_data = data[strtab["sh_offset"]:strtab["sh_offset"] + strtab["sh_size"]]
        count = symtab["sh_size"] // 16
        for i in range(count):
            st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from(
                "<IIIBBH", data, symtab["sh_offset"] + i * 16
            )
            symbols.append({
                "name": cstr(str_data, st_name),
                "value": st_value,
                "size": st_size,
                "info": st_info,
                "shndx": st_shndx,
            })

    text_sec = sec_by_name.get(".text")
    text_bytes = b""
    text_addr = 0
    if text_sec:
        text_addr = text_sec["sh_addr"]
        text_bytes = data[text_sec["sh_offset"]:text_sec["sh_offset"] + text_sec["sh_size"]]

    return {
        "machine": e_machine,
        "flags": e_flags,
        "symbols": symbols,
        "text_addr": text_addr,
        "text_bytes": text_bytes,
    }


def is_arm32_vfp_or_neon(insn: int) -> bool:
    cond = (insn >> 28) & 0xF
    if cond == 0xF:
        # Unconditional Advanced SIMD (NEON) & VFP encodings
        op1 = (insn >> 24) & 0xF
        if op1 in (0x2, 0x3):  # 0xF2xxxxxx / 0xF3xxxxxx: NEON data-processing
            return True
        if op1 == 0x4 and ((insn >> 20) & 0xF) in (0x0, 0x2, 0x4, 0x6, 0x8, 0xA, 0xC, 0xE):
            return True  # 0xF4xxxxxx: NEON element/structure load/store (VLD1/VST1..)
        if op1 in (0xC, 0xD, 0xE) and ((insn >> 8) & 0xE) == 0xA:
            return True  # Unconditional cp10/cp11 VFP/NEON
        return False

    # Conditional coprocessor 10/11 (VFPv2/v3/v4):
    # - 110x (0xC/0xD): VLDR/VSTR/VPUSH/VPOP/VLDM/VSTM/VMOV(64-bit)
    # - 1110 (0xE): VADD/VSUB/VMUL/VDIV/VCVT/VCMP/VMOV/VMRS/VMSR
    op1 = (insn >> 24) & 0xF
    if op1 in (0xC, 0xD, 0xE):
        cp = (insn >> 8) & 0xF
        if cp in (10, 11):
            return True
    return False


def is_thumb32_vfp_or_neon(hw1: int, hw2: int) -> bool:
    # Coprocessor 10/11 VFP in Thumb-2: 0xEC00..0xEEFF / 0xFC00..0xFEFF with cp=10/11 in hw2[11:8]
    if ((hw1 & 0xFE00) in (0xEC00, 0xFC00) or (hw1 & 0xFF00) in (0xEE00, 0xFE00)):
        if (hw2 & 0x0E00) == 0x0A00:
            return True
    # Thumb-2 Advanced SIMD (NEON): 0xEFxx / 0xFFxx and 0xF90x..0xF9Ex
    if (hw1 & 0xEF00) == 0xEF00:
        return True
    if (hw1 & 0xFF10) == 0xF900:
        return True
    return False


def verify_arm_debug_binary(debug_bin: str):
    print(f"[Verify] Inspecting unstripped debug ELF: {debug_bin}")
    elf = parse_elf32_le(debug_bin)

    # 1. ELF ABI check
    e_machine = elf["machine"]
    e_flags = elf["flags"]
    eabi_ver = (e_flags >> 24) & 0xFF
    is_soft = bool(e_flags & 0x200)
    is_hard = bool(e_flags & 0x400)
    print(f"  ELF: machine={e_machine} (ARM=40), EABI=v{eabi_ver}, flags=0x{e_flags:08x}, "
          f"soft={is_soft}, hard={is_hard}")
    if e_machine != 40 or not is_soft or is_hard:
        raise RuntimeError(f"Invalid ARM soft-float ELF header (machine={e_machine}, flags=0x{e_flags:08x})")

    # 2. Symbol table check (B2): MUST assert >100 symbols to prevent empty-table false pass
    syms = elf["symbols"]
    print(f"  .symtab total symbols: {len(syms)}")
    if len(syms) <= 100:
        raise RuntimeError(
            f"Unstripped debug binary has only {len(syms)} symbols (expected >100); "
            "refusing to treat empty .symtab as pass"
        )

    bad_syms = []
    for s in syms:
        low = s["name"].lower()
        for fb in FORBIDDEN_SYMBOLS:
            if fb in low:
                bad_syms.append(f"{s['name']}@0x{s['value']:x}")
    if bad_syms:
        raise RuntimeError(f"Forbidden random/getrandom symbols found: {bad_syms}")
    print(f"  Forbidden symbols ({', '.join(FORBIDDEN_SYMBOLS)}): 0 hits [PASS]")

    # 3. VFP/NEON instruction scan across .text skipping $d literal pools (B1)
    marks = []
    for s in syms:
        n = s["name"]
        if n in ("$a", "$t", "$d") or n.startswith(("$a.", "$t.", "$d.")):
            marks.append((s["value"], n[:2]))
    marks.sort(key=lambda x: x[0])
    mark_addrs = [m[0] for m in marks]

    def mode_at(va: int) -> str:
        if not marks:
            return "$a"
        idx = bisect.bisect_right(mark_addrs, va)
        return "$a" if idx == 0 else marks[idx - 1][1]

    text = elf["text_bytes"]
    text_addr = elf["text_addr"]
    if not text:
        raise RuntimeError("Missing .text section in debug ELF")

    vfp_hits = []
    insn_count = 0
    off = 0
    nbytes = len(text)
    while off + 2 <= nbytes:
        va = text_addr + off
        mode = mode_at(va)
        if mode == "$d":
            off += 4 if (off + 4 <= nbytes) else 2
            continue
        if mode == "$t":
            hw1 = struct.unpack_from("<H", text, off)[0]
            is32 = (hw1 & 0xF800) in (0xE800, 0xF000, 0xF800)
            if is32 and off + 4 <= nbytes:
                hw2 = struct.unpack_from("<H", text, off + 2)[0]
                if is_thumb32_vfp_or_neon(hw1, hw2):
                    vfp_hits.append(f"0x{va:08x}: Thumb2 0x{hw1:04x} 0x{hw2:04x}")
                insn_count += 1
                off += 4
            else:
                insn_count += 1
                off += 2
            continue

        if off + 4 > nbytes:
            break
        insn = struct.unpack_from("<I", text, off)[0]
        insn_count += 1
        if is_arm32_vfp_or_neon(insn):
            vfp_hits.append(f"0x{va:08x}: ARM 0x{insn:08x}")
        off += 4

    print(f"  .text VFP/NEON opcode scan: {insn_count} insns ({len(marks)} $a/$t/$d marks), "
          f"{len(vfp_hits)} hits")
    if vfp_hits:
        raise RuntimeError(f"VFP/NEON instructions detected (first 10): {vfp_hits[:10]}")

    # Optional secondary check via llvm-objdump if installed on host
    objdump = shutil.which("llvm-objdump")
    if objdump:
        res = run([objdump, "-d", debug_bin], capture_output=True, text=True)
        hits = [ln.strip() for ln in res.stdout.splitlines() if VFP_MNEMONIC_RE.search(ln)]
        if hits:
            raise RuntimeError(f"llvm-objdump detected VFP/NEON mnemonics: {hits[:10]}")
        print("  llvm-objdump secondary VFP/NEON scan: 0 hits [PASS]")


def build_arm(zig: str, bear_dir: str):
    os.makedirs(ARM_BUILD_DIR, exist_ok=True)
    obj_dir = os.path.join(ARM_BUILD_DIR, "obj")
    os.makedirs(obj_dir, exist_ok=True)
    bear_lib = build_bearssl_arm(zig, bear_dir)
    bear_inc = os.path.join(bear_dir, "inc")

    cpp_srcs = [
        os.path.join(SRC_DIR, "core", "config.cpp"),
        os.path.join(SRC_DIR, "core", "logger.cpp"),
        os.path.join(SRC_DIR, "core", "codec.cpp"),
        os.path.join(SRC_DIR, "core", "state_file.cpp"),
        os.path.join(SRC_DIR, "net", "dns.cpp"),
        os.path.join(SRC_DIR, "net", "sntp.cpp"),
        os.path.join(SRC_DIR, "net", "http_client.cpp"),
        os.path.join(SRC_DIR, "net", "wifi_manager.cpp"),
        os.path.join(SRC_DIR, "modem", "goahead_modem.cpp"),
        os.path.join(SRC_DIR, "notify", "telegram_notifier.cpp"),
        os.path.join(SRC_DIR, "notify", "qq_notifier.cpp"),
        os.path.join(SRC_DIR, "app", "led_controller.cpp"),
        os.path.join(SRC_DIR, "app", "sms_pipeline.cpp"),
        os.path.join(SRC_DIR, "app", "main.cpp"),
    ]

    compile_flags = [
        zig, "c++",
        "-target", "arm-linux-musleabi", "-mcpu=baseline",
        "-std=c++17", "-fno-exceptions", "-fno-rtti",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-fno-threadsafe-statics",
        "-Os", "-g", "-Wall", "-Wextra", "-Werror",
        "-ffunction-sections", "-fdata-sections",
        f"-I{SRC_DIR}", f"-I{bear_inc}",
    ]

    print(f"[ARM] Compiling {len(cpp_srcs)} C++17 translation units (soft-float, zero-libunwind)...")
    def compile_cpp(src_path: str) -> str:
        rel = os.path.relpath(src_path, SRC_DIR).replace(os.sep, "_")
        obj_path = os.path.join(obj_dir, rel + ".o")
        run(compile_flags + ["-c", src_path, "-o", obj_path])
        return obj_path

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        objs = list(ex.map(compile_cpp, cpp_srcs))

    link_base = [
        zig, "cc",
        "-target", "arm-linux-musleabi", "-mcpu=baseline",
        "-static", "-Wl,--gc-sections",
    ]

    # Step 1: Link unstripped debug intermediate binary (preserves .symtab + $a/$t/$d for B1/B2!)
    debug_bin = os.path.join(ARM_BUILD_DIR, "smsfwd.debug")
    print(f"[ARM] Linking unstripped debug binary for verification: {debug_bin}")
    run(link_base + objs + [bear_lib, "-o", debug_bin])

    # Step 2: Run post-build ELF / symbol / VFP checks (fail build if any check fails)
    verify_arm_debug_binary(debug_bin)

    # Step 3: Link final stripped release binary from the exact same verified object files
    release_bin = os.path.join(ARM_BUILD_DIR, "smsfwd")
    print(f"[ARM] Linking final stripped release binary: {release_bin}")
    run(link_base + ["-Wl,-s"] + objs + [bear_lib, "-o", release_bin])

    raw_bytes = open(release_bin, "rb").read()
    raw_sz = len(raw_bytes)
    jffs2_est = sum(len(zlib.compress(raw_bytes[i:i + 4096], 6)) for i in range(0, raw_sz, 4096))

    print(f"\n[ARM] Build artifact summary:")
    print(f"  Binary path:        {release_bin}")
    print(f"  Raw size:           {raw_sz:7d} bytes ({raw_sz / 1024:.1f} KB) [limit < 250 KB]")
    print(f"  Est. JFFS2 (zlib):  {jffs2_est:7d} bytes ({jffs2_est / 1024:.1f} KB) [limit < 160 KB]")

    if raw_sz >= ARM_RAW_LIMIT_BYTES:
        raise RuntimeError(f"ARM binary raw size {raw_sz} exceeds 250 KB budget!")
    if jffs2_est >= ARM_JFFS2_LIMIT_BYTES:
        raise RuntimeError(f"ARM binary estimated JFFS2 size {jffs2_est} exceeds 160 KB budget!")
    print("[ARM] All size and binary verification checks PASSED.")


def build_and_run_host_tests(zig: str, bear_dir: str):
    os.makedirs(HOST_BUILD_DIR, exist_ok=True)
    bear_inc = os.path.join(bear_dir, "inc")
    ext = ".exe" if os.name == "nt" else ""

    common = [
        zig, "c++",
        "-std=c++17", "-fno-exceptions", "-fno-rtti",
        "-O1", "-g", "-Wall", "-Wextra", "-Werror",
        f"-I{SRC_DIR}", f"-I{bear_inc}",
    ]

    suites = [
        (
            "test_codec",
            [
                os.path.join(TEST_DIR, "test_codec.cpp"),
                os.path.join(SRC_DIR, "core", "codec.cpp"),
                os.path.join(SRC_DIR, "core", "config.cpp"),
                os.path.join(SRC_DIR, "core", "logger.cpp"),
                os.path.join(SRC_DIR, "core", "state_file.cpp"),
                os.path.join(SRC_DIR, "notify", "telegram_notifier.cpp"),
                os.path.join(SRC_DIR, "notify", "qq_notifier.cpp"),
            ],
        ),
        (
            "test_config",
            [
                os.path.join(TEST_DIR, "test_config.cpp"),
                os.path.join(SRC_DIR, "core", "config.cpp"),
                os.path.join(SRC_DIR, "core", "logger.cpp"),
            ],
        ),
        (
            "test_pipeline",
            [
                os.path.join(TEST_DIR, "test_pipeline.cpp"),
                os.path.join(SRC_DIR, "core", "codec.cpp"),
                os.path.join(SRC_DIR, "core", "config.cpp"),
                os.path.join(SRC_DIR, "core", "logger.cpp"),
                os.path.join(SRC_DIR, "core", "state_file.cpp"),
                os.path.join(SRC_DIR, "app", "sms_pipeline.cpp"),
            ],
        ),
        (
            "test_led",
            [
                os.path.join(TEST_DIR, "test_led.cpp"),
                os.path.join(SRC_DIR, "core", "logger.cpp"),
                os.path.join(SRC_DIR, "app", "led_controller.cpp"),
            ],
        ),
    ]

    for name, srcs in suites:
        exe = os.path.join(HOST_BUILD_DIR, name + ext)
        print(f"[HostTest] Building {name}...")
        run(common + srcs + ["-o", exe])
        print(f"[HostTest] Running {name}...")
        run([exe])

    print("[HostTest] ALL unit test suites PASSED.")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode == "clean":
        if os.path.isdir(BUILD_DIR):
            shutil.rmtree(BUILD_DIR)
            print(f"Cleaned {BUILD_DIR}")
        return

    zig = find_zig()
    bear_dir = find_bearssl()
    print(f"Using zig:     {zig}")
    print(f"Using BearSSL: {bear_dir}")

    if mode in ("all", "test"):
        build_and_run_host_tests(zig, bear_dir)
    if mode in ("all", "arm"):
        build_arm(zig, bear_dir)
    if mode not in ("all", "test", "arm"):
        print(f"Unknown mode: {mode} (use: all | test | arm | clean)", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
