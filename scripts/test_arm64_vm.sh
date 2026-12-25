#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the Linux ARM64 checks on Apple Silicon in a disposable Ubuntu guest.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if [[ $(uname -sm) != "Darwin arm64" || $# -gt 1 || ${1:-} != "" && $1 != --interop ]]; then
  echo "usage on Apple Silicon: $0 [--interop]" >&2
  exit 2
fi
qemu=$(command -v qemu-system-aarch64) || { echo "Install QEMU with brew install qemu" >&2; exit 2; }
fw="$(dirname "$qemu")/../share/qemu"
cache="$PWD/.verify-work/arm64-vm"
mkdir -p "$cache"
run=$(mktemp -d "$cache/run.XXXXXX")
log="$run/console.log"
trap 'rm -f "$run"/{os.qcow2,vars.fd,seed.iso,sources.tgz,download.img,SHA256SUMS}; rm -rf "$run/seed"' EXIT
echo "Ubuntu ARM64 serial log: $log"

# Include the working tree changes, without .git, host credentials or build products.
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$run/sources.tgz" Makefile baby-mlkem.c baby_mlkem_api.{c,h} \
  test.c test_product.c bench.c acvp_mlkem768_vectors.h ntt_roots_generated.h \
  keccakf1600_avx2.h scripts/generate_ntt_constants.c scripts/verify_arm64.sh scripts/check_neon_{helpers,sha3}.py \
  scripts/{bench_arm64,fetch_arm_comparators,build_arm_liboqs,build_arm_mlkem_native,build_arm_pqclean}.sh \
  scripts/goal_size_adapter{.h,_test.c} scripts/test_openssl_interop.c \
  scripts/goal_size_{baby,kyber,liboqs,mlkem_native}_adapter.c benchmarks/2026-12-21-speed/revisions.txt

cd "$run"
mkdir seed
echo "instance-id: baby-mlkem-${run##*/}" > seed/meta-data
cat > seed/user-data <<'GUEST'
#!/bin/bash
set -euo pipefail
finish() {
  rc=$?
  printf '\nBABY_ARM64_VM_EXIT=%s\n' "$rc" >/dev/ttyAMA0 || true
  systemctl --no-block poweroff
}
trap finish EXIT
# A login prompt on this UART can hang up an already open output descriptor.
systemctl mask --runtime --now serial-getty@ttyAMA0.service
exec >/dev/ttyAMA0 2>&1
uname -a
test "$(uname -m)" = aarch64
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any -qq update
apt-get -o Acquire::Retries=3 -o Dpkg::Use-Pty=0 -qq install -y --no-install-recommends \
  build-essential clang python3 git cmake ca-certificates
cd /home/ubuntu
runuser -u ubuntu -- bash -seu <<'CHECKS'
mkdir baby-mlkem
cd baby-mlkem
set -o pipefail
base64 -d <<'SOURCES' | tar xzf -
GUEST
base64 -i sources.tgz -b 76 >> seed/user-data
cat >> seed/user-data <<'GUEST'
SOURCES
for cc in gcc clang; do
  CC="$cc" bash scripts/verify_arm64.sh
done
GUEST
if [[ ${1:-} == --interop ]]; then
  cat >> seed/user-data <<'GUEST'
bash scripts/fetch_arm_comparators.sh
for cc in gcc clang; do
  CC="$cc" bash scripts/bench_arm64.sh --check-only
done
GUEST
fi
echo CHECKS >> seed/user-data
hdiutil makehybrid -quiet -iso -joliet -default-volume-name CIDATA -o seed.iso seed
cp "$fw/edk2-aarch64-vars.fd" vars.fd

url=https://cloud-images.ubuntu.com/noble/current
image=noble-server-cloudimg-arm64.img
if [[ ! -f "$cache/$image" ]]; then
  curl -fsSL --retry 3 "$url/SHA256SUMS" -o SHA256SUMS
  digest=$(awk -v name="$image" '$2 == name || $2 == "*"name {print $1}' SHA256SUMS)
  [[ $digest =~ ^[0-9a-f]{64}$ ]] || { echo "Missing Ubuntu image checksum" >&2; exit 1; }
  curl -fSL --retry 3 "$url/$image" -o download.img
  echo "$digest  download.img" | shasum -a 256 -c -
  echo "$digest  $image" > "$cache/$image.sha256"
  mv download.img "$cache/$image"
else
  (cd "$cache" && shasum -a 256 -c "$image.sha256")
fi
qemu-img create -f qcow2 -F qcow2 -b "$cache/$image" os.qcow2 16G
# No host directory mounts or port forwarding. Bound boot and package installation time.
python3 - "$qemu" -machine virt,accel=hvf -cpu host -smp 4 -m 4096 \
  -display none -monitor none -serial file:console.log -no-reboot \
  -drive if=pflash,format=raw,unit=0,readonly=on,file="$fw/edk2-aarch64-code.fd" \
  -drive if=pflash,format=raw,unit=1,file=vars.fd \
  -drive if=virtio,format=qcow2,file=os.qcow2 \
  -drive if=virtio,format=raw,readonly=on,file=seed.iso \
  -nic user,model=virtio-net-pci <<'PY'
import subprocess
import sys

try:
    subprocess.run(sys.argv[1:], check=True, timeout=1800)
except subprocess.TimeoutExpired:
    sys.exit("VM timed out after 30 minutes. Check console.log.")
PY
tr -d '\r' < console.log | grep -E '^(Linux |arm64_|neon_|ARM64 product|BABY_ARM64_VM_EXIT=)' || true
if ! tr -d '\r' < console.log | grep -x 'BABY_ARM64_VM_EXIT=0' >/dev/null; then
  sed -n '/^Linux .*aarch64/,/^BABY_ARM64_VM_EXIT=/p' console.log | tail -n 35 >&2
  echo "Ubuntu checks failed. See $log" >&2
  exit 1
fi
