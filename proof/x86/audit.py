#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Collect local x86 product evidence or replay it without executing the product."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile

from check import HERE, PILOT, output, require
from check_path import LINKS, verify

ROOT = HERE.parents[1]
PROFILES = {
    "native": ("clang", "native"),
    "avx2": ("clang", "x86-64-v3"),
    "clang-v3": ("clang", "x86-64-v3"),
    "gcc-v3": ("gcc", "x86-64-v3"),
    "clang-v4": ("clang", "x86-64-v4"),
    "gcc-v4": ("gcc", "x86-64-v4"),
    "znver4": ("clang", "znver4"),
}
OBJECTS = {"regular": "baby_mlkem768_product.o", "fenced": "baby_mlkem768_x86_fenced.o"}
HEADER = ("build\tmode\tlink\tpublic_results\tborrowed_reads\tstack_reads\tinitial_lanes\t"
          "refill_lanes\tcleanup_events\tobject_sha256\tlink_sha256\tpolicy_sha256\tcertificate_sha256")


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def manifest(root):
    return "".join(f"{digest(p)}  {p.relative_to(root)}\n" for p in sorted(root.rglob("*"))
                   if p.is_file() and p != root/"SHA256SUMS" and "__pycache__" not in p.parts)


def host():
    cpus = []
    for block in Path("/proc/cpuinfo").read_text().strip().split("\n\n"):
        fields = dict((k.strip(), v.strip()) for line in block.splitlines() if ":" in line
                      for k, v in [line.split(":", 1)])
        if int(fields["processor"]) in os.sched_getaffinity(0):
            cpus.append(fields)
    require(cpus and platform.machine() == "x86_64", "expected a Linux x86-64 host")
    keys = ("model name", "vendor_id", "cpu family", "model", "stepping", "microcode")
    cpu = {k: sorted({c.get(k, "unreported") for c in cpus}) for k in keys}
    cpu["shared_flags"] = sorted(set.intersection(*(set(c["flags"].split()) for c in cpus)))
    cpu["allowed_cpus"] = len(cpus)
    loader = output("/lib64/ld-linux-x86-64.so.2", "--help")
    cpu["supported_levels"] = re.findall(r"(x86-64-v[234]) \(supported, searched\)", loader)
    return cpu


def compatible(cpu, arch):
    if arch == "znver4":
        # Only run this explicit CPU build on the recorded Zen 4 family/model.
        return (cpu["vendor_id"] == ["AuthenticAMD"] and cpu["cpu family"] == ["25"]
                and cpu["model"] == ["24"] and "x86-64-v4" in cpu["supported_levels"]
                and {"avx512_vbmi2", "avx512vbmi", "avx512_vnni"} <= set(cpu["shared_flags"]))
    if arch == "native":
        return ("x86-64-v3" in cpu["supported_levels"] and
                all(len(cpu[k]) == 1 for k in ("vendor_id", "cpu family", "model", "stepping")))
    return arch in cpu["supported_levels"]


def snapshot(dst):
    # Explicit allowlist. Do not package the user's checkout or Git metadata.
    targets = [ROOT/n for n in (
        "Makefile LICENSE NOTICE THIRD_PARTY_NOTICES.md SECURITY.md test.c test_product.c bench.c "
        "baby-mlkem.c baby_mlkem_api.c baby_mlkem_api.h acvp_mlkem768_vectors.h "
        "keccakf1600_avx2.h ntt_roots_generated.h scripts/generate_ntt_constants.c "
        "scripts/goal_speed_profile.sh avx2_shared_constants.S ntt_roots_avx2_constants.S "
        "mlkem_decide_x86.S keccakf8_matrix_avx512.S sha3_256_1184_avx512vl.S").split()]
    targets += [p for p in HERE.iterdir() if p.suffix in (".py", ".c", ".lean", ".md", ".mk")]
    targets += [PILOT/"lean-toolchain", *PILOT.glob("*.lean")]
    for src in targets:
        target = dst/src.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def build(source, name, dest):
    cc, arch = PROFILES[name]
    dest.mkdir()
    # Use the same product flag selection as the paired measurement.
    script = """
set -e
if [[ $1 == native || $1 == avx2 ]]; then
  source scripts/goal_speed_profile.sh
  goal_speed_configure_profile "$1" "$2"
else
  export ARCH_CFLAGS="-march=$3"
fi
echo "ARCH_CFLAGS=$ARCH_CFLAGS"
make -s -j3 CC="$2" ARCH_CFLAGS="$ARCH_CFLAGS" test test-product \\
  verify-x86-decision verify-x86-keccak verify-x86-path test-x86-fenced
"""
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)/"src"
        shutil.copytree(source, work)
        env = {k: os.environ[k] for k in ("HOME", "PATH", "ELAN_HOME") if k in os.environ}
        env.update(REQUIRE_X86_MATRIX_INPUTS="1", LC_ALL="C", CC=cc)
        with (dest/"build.log").open("w") as log:
            subprocess.run(["bash", "-c", script, "audit", name, cc, arch], check=True,
                           cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT)
        for obj in (*LINKS.values(), *OBJECTS.values()):
            shutil.copyfile(work/obj, dest/obj)
        for mode, obj in OBJECTS.items():
            src = work/".verify-work/x86"/mode/digest(dest/obj)
            (dest/mode).mkdir()
            for link in LINKS:
                for suffix in ("", ".policy", ".cert"):
                    shutil.copyfile(src/(link+suffix), dest/mode/(link+suffix))


def records(folder, name):
    log = (folder/"build.log").read_text()
    require(log.count("trace_certificate=PASS") == 6 and log.count("fenced_corpus=PASS") == 2,
            f"incomplete proof log for {name}")
    for mode, obj in OBJECTS.items():
        sha = digest(folder/obj)
        match = re.findall(rf"^{mode} cleanup=PASS operations=9 events=(\d+) object_sha256={sha}$", log, re.M)
        require(len(match) == 1, f"missing cleanup record for {name} {mode}")
        for link in LINKS:
            path = folder/mode/link
            policy, cert = path.with_suffix(".policy"), path.with_suffix(".cert")
            lines = policy.read_text().splitlines()
            counts = [sum(bool(re.match(pattern, line)) for line in lines) for pattern in
                      ("^[0-9a-f]+ ", "^matrix-word ", "^derived ", "^matrix-input ", "^matrix-refill ")]
            require(counts[3:] in ([4, 0], [8, 8]), "unexpected matrix coverage")
            yield "\t".join(map(str, (name, mode, link, *counts, match[0], sha,
                                      digest(path), digest(policy), digest(cert))))


def collect(root, profiles):
    cpu = host()
    require(all(compatible(cpu, PROFILES[p][1]) for p in profiles),
            "unsupported CPU profile, choose a supported subset")
    root.mkdir(parents=True)
    snapshot(root/"source")
    tools = {p: output(p, "--version").splitlines()[0] for p in
             sorted({"ld", "objdump", "python3"} | {PROFILES[p][0] for p in profiles})}
    metadata = dict(cpu=cpu, profiles=profiles, kernel=platform.release(), tools=tools,
                    lean=(PILOT/"lean-toolchain").read_text().strip(),
                    independent_review="pending", instruction_latency="unverified")
    (root/"host.json").write_text(json.dumps(metadata, indent=2, sort_keys=True)+"\n")
    rows = [HEADER]
    subprocess.run(["python3", "-B", root/"source/proof/x86/test_models.py"], check=True)
    for name in profiles:
        print(f"building {name}", flush=True)
        build(root/"source", name, root/name)
        rows.extend(records(root/name, name))
    require(cpu == host(), "CPU or microcode changed during collection")
    (root/"coverage.tsv").write_text("\n".join(rows)+"\n")
    (root/"SHA256SUMS").write_text(manifest(root))
    print(f"evidence=PASS links={len(rows)-1} manifest_sha256={digest(root/'SHA256SUMS')}")


def replay(root):
    require(manifest(root) == (root/"SHA256SUMS").read_text(), "evidence digest mismatch")
    os.environ["REQUIRE_X86_MATRIX_INPUTS"] = "1"
    rows = [HEADER]
    for name in json.loads((root/"host.json").read_text())["profiles"]:
        cc, _ = PROFILES[name]
        folder = root/name
        rows.extend(records(folder, name))
        for mode, product in OBJECTS.items():
            # Relink from the supplied objects and regenerate the translation.
            # No target instructions are executed during this step.
            os.chdir(folder/mode)
            with tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                for exe, harness in LINKS.items():
                    verify(mode, work, folder/product, [cc], folder/harness, exe)
                    for suffix in ("", ".policy", ".cert"):
                        p = Path(exe+suffix)
                        require(p.read_bytes() == (work/p).read_bytes(), f"replay mismatch {p}")
    require((root/"coverage.tsv").read_text() == "\n".join(rows)+"\n", "coverage mismatch")
    print(f"replay=PASS links={len(rows)-1}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("collect", "replay"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--profiles", choices=tuple(PROFILES), nargs="+", default=["native", "avx2"])
    args = parser.parse_args()
    if args.action == "collect":
        collect(args.directory.resolve(), list(dict.fromkeys(args.profiles)))
    else:
        replay(args.directory.resolve())
