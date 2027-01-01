#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the API test and both benchmarks. Optionally publish a fenced SIMD object."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check import HERE, PILOT, output, require
from lift import check_clear
from path_model import certificate, regions

CORPUS = "e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67"
LINKS = {
    "product_testc": "test_product.o",
    "bench_productc": "bench_product.o",
    "bench_checkedc": "bench_checked.o",
}


def verify(profile, work, obj, compiler, inputs, name):
    exe, linkmap = work/name, work/(name + ".map")
    subprocess.run([*compiler, inputs, obj, "-o", exe, "-Wl,-Map," + str(linkmap)], check=True)
    if profile == "regular":
        require(exe.read_bytes() == Path(name).read_bytes(),
                f"{name} differs from relink with map. Run make clean and rebuild")
    print(f"{name} sha256={hashlib.sha256(exe.read_bytes()).hexdigest()}", flush=True)
    check_clear(exe, require_memset=True)
    cert = work/(name + ".cert")
    policy = work/(name + ".policy")
    cert.write_text(certificate(exe, regions(obj, linkmap), profile == "fenced", policy,
                                require_matrix=os.getenv("REQUIRE_X86_MATRIX_INPUTS") == "1"))
    pin = (PILOT/"lean-toolchain").read_text().strip()
    env = dict(os.environ, ELAN_TOOLCHAIN=pin, LEAN_PATH=str(work))
    require(output("lean", "--version", env=env).startswith("Lean (version " + pin.split(":v")[1] + ","),
            f"expected {pin}")
    log = output("lean", "-DwarningAsError=true", "--run", HERE/"Trace.lean", profile, cert, env=env)
    for theorem in ("traces", "barriers", "guarded_edge", "leaf_return", "passed_words"):
        require(f"'X86Trace.{theorem}' depends on axioms: [propext, Classical.choice, Quot.sound]"
                in log.splitlines(), "missing theorem or unexpected axiom")
    require("trace_certificate=PASS" in log, "trace check failed")
    print(log.splitlines()[-1], flush=True)


def main():
    mode, *compiler = sys.argv[1:]
    require(mode in ("regular", "fenced", "test") and compiler, "use make verify-x86-path")
    profile = "regular" if mode == "regular" else "fenced"
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        obj = Path("baby_mlkem768_product.o")
        if profile == "fenced":
            env = dict(os.environ, MAKEFLAGS="", MFLAGS="")
            subprocess.run(["make", "-s", "-f", HERE/"fenced.mk", "assemble-fenced",
                            "work=" + tmp, "CC=" + compiler[0]], check=True, env=env)
            obj = work/"fenced.o"
        for name, inputs in LINKS.items():
            verify(profile, work, obj, compiler, inputs, name)
        if mode == "test":
            subprocess.run([work/"product_testc"], check=True)
            for variant, product in (("regular", Path("baby_mlkem768_product.o")), ("fenced", obj)):
                test = work/"cleanup"
                subprocess.run([*compiler, "-I.", "-fno-builtin", HERE/"test_cleanup.c",
                                product, "-Wl,--wrap=memset", "-o", test], check=True)
                print(f"{variant} {output(test).strip()} object_sha256="
                      f"{hashlib.sha256(product.read_bytes()).hexdigest()}", flush=True)
            for name in ("bench_productc", "bench_checkedc"):
                corpus = subprocess.check_output([work/name, "--emit-corpus"])
                require(len(corpus) == 381228 and hashlib.sha256(corpus).hexdigest() == CORPUS,
                        f"unexpected fenced corpus for {name}")
                print(f"fenced_corpus=PASS bytes={len(corpus)} file={name}")
        digest = hashlib.sha256(obj.read_bytes()).hexdigest()
        dest = Path(".verify-work/x86")/profile/digest
        dest.mkdir(parents=True, exist_ok=True)
        for file in work.iterdir():
            if file.suffix in (".cert", ".policy") or file.name in LINKS:
                shutil.copy2(file, dest/file.name)
        if profile == "fenced":
            shutil.copy2(obj, "baby_mlkem768_x86_fenced.o")
        print(f"trace_evidence={dest}")


if __name__ == "__main__":
    main()
