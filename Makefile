# SPDX-License-Identifier: Apache-2.0

PQ_FIPS_DIR = include/pqclean
PQ_AVX2_ROOT = include/pqclean_avx2
PQ_AVX2_DIR = $(PQ_AVX2_ROOT)/ml-kem-768-avx2
PQ_AVX2_KECCAK_DIR = $(PQ_AVX2_ROOT)/keccak4x
KY_UP_ROOT = include/kyber_upstream
KY_UP_AVX2_DIR = $(KY_UP_ROOT)/avx2
KY_UP_AVX2_KECCAK_DIR = $(KY_UP_AVX2_DIR)/keccak4x
PQ_FIPS_SRCS = $(PQ_FIPS_DIR)/fips202.c
PQ_AVX2_SRCS = \
	$(PQ_AVX2_DIR)/cbd.c \
	$(PQ_AVX2_DIR)/consts.c \
	$(PQ_AVX2_DIR)/fips202x4.c \
	$(PQ_AVX2_DIR)/indcpa.c \
	$(PQ_AVX2_DIR)/kem.c \
	$(PQ_AVX2_DIR)/poly.c \
	$(PQ_AVX2_DIR)/polyvec.c \
	$(PQ_AVX2_DIR)/rejsample.c \
	$(PQ_AVX2_DIR)/symmetric-shake.c \
	$(PQ_AVX2_DIR)/verify.c \
	$(PQ_AVX2_DIR)/basemul.S \
	$(PQ_AVX2_DIR)/fq.S \
	$(PQ_AVX2_DIR)/invntt.S \
	$(PQ_AVX2_DIR)/ntt.S \
	$(PQ_AVX2_DIR)/shuffle.S \
	$(PQ_AVX2_KECCAK_DIR)/KeccakP-1600-times4-SIMD256.c \
	$(PQ_AVX2_ROOT)/randombytes.c
KY_UP_AVX2_SRCS = \
	$(KY_UP_AVX2_DIR)/kem.c \
	$(KY_UP_AVX2_DIR)/indcpa.c \
	$(KY_UP_AVX2_DIR)/polyvec.c \
	$(KY_UP_AVX2_DIR)/poly.c \
	$(KY_UP_AVX2_DIR)/consts.c \
	$(KY_UP_AVX2_DIR)/rejsample.c \
	$(KY_UP_AVX2_DIR)/cbd.c \
	$(KY_UP_AVX2_DIR)/verify.c \
	$(KY_UP_AVX2_DIR)/fips202.c \
	$(KY_UP_AVX2_DIR)/fips202x4.c \
	$(KY_UP_AVX2_DIR)/symmetric-shake.c \
	$(KY_UP_AVX2_DIR)/randombytes.c \
	$(KY_UP_AVX2_DIR)/basemul.S \
	$(KY_UP_AVX2_DIR)/fq.S \
	$(KY_UP_AVX2_DIR)/invntt.S \
	$(KY_UP_AVX2_DIR)/ntt.S \
	$(KY_UP_AVX2_DIR)/shuffle.S \
	$(KY_UP_AVX2_KECCAK_DIR)/KeccakP-1600-times4-SIMD256.c

ifeq ($(origin CC),default)
ifneq ($(shell command -v clang >/dev/null 2>&1 && echo yes),)
CC := clang
else
CC := gcc
endif
endif
OPT_CFLAGS ?= -O2 -flto -fno-semantic-interposition
EXTRA_CFLAGS ?= -funroll-loops -fomit-frame-pointer -fno-stack-protector -falign-loops=32 -finline-functions
ifneq ($(findstring clang,$(notdir $(CC))),)
ifeq ($(origin OPT_CFLAGS), file)
OPT_CFLAGS := -O3 -fno-semantic-interposition -fvisibility=hidden
endif
ifeq ($(origin EXTRA_CFLAGS), file)
EXTRA_CFLAGS := -fomit-frame-pointer -fno-stack-protector -falign-loops=64 -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-strict-aliasing
ifneq ($(findstring -mavx2,$(ARCH_CFLAGS)),)
ifneq ($(findstring -mno-avx512f,$(ARCH_CFLAGS)),)
EXTRA_CFLAGS := $(filter-out -falign-loops=64,$(EXTRA_CFLAGS)) -falign-loops=32
endif
endif
endif
endif
PRODUCT_LTO_FINAL_FLAGS =
ifeq ($(findstring clang,$(notdir $(CC))),)
ifneq ($(filter -flto%,$(OPT_CFLAGS)),)
PRODUCT_LTO_FINAL_FLAGS += -flinker-output=nolto-rel
endif
endif
ASFLAGS ?= -Wa,--noexecstack
CFLAGS = -D_GNU_SOURCE $(OPT_CFLAGS) -Wall -Wextra -std=c99 $(EXTRA_CFLAGS)
# Detect the compiler target even when cross-compiling.
TARGET_DEFS := $(shell $(CC) $(CFLAGS) $(ARCH_CFLAGS) -dM -E -x c /dev/null 2>/dev/null | \
	awk '$$2 ~ /^(__MACH__|__ELF__|__x86_64__|__aarch64__)$$/ { print $$2 }')
ifneq ($(filter __MACH__,$(TARGET_DEFS)),)
ifeq ($(origin OPT_CFLAGS),file)
OPT_CFLAGS := $(filter-out -fno-semantic-interposition,$(OPT_CFLAGS))
endif
endif
ifneq ($(filter __aarch64__,$(TARGET_DEFS)),)
# Clang can omit native extensions such as SHA3 with -march=native.
ARCH_CFLAGS ?= -mcpu=native
endif
ARCH_CFLAGS ?= -march=native
TARGET = testc
BENCH_TARGET = benchc
BENCH_PRODUCT_TARGET = bench_productc
BENCH_PRODUCT_OBJ = bench_product.o
BENCH_NTT_TARGET = bench_nttc
BENCH_KECCAK_TARGET = bench_keccakc
BENCH_KECCAK_VENDOR_TARGET = bench_keccak_vendorc
BENCH_STAGES_TARGET = bench_core_stagesc
PRODUCT_TARGET = baby_mlkem768_product.o
NORMALIZED_TARGET = baby_mlkem768_benchmark.o
NORMALIZED_API_OBJ = baby_mlkem_api.benchmark.o
PRODUCT_TEST_TARGET = product_testc
NTT_ROOTS_HEADER = ntt_roots_generated.h
NTT_ROOTS_AVX2_ASM = ntt_roots_avx2_constants.S
AVX2_SHARED_CONSTANTS_ASM = avx2_shared_constants.S
NTT_ROOTS_GENERATOR = scripts/generate_ntt_constants.c
HOSTCC ?= cc
PRODUCT_CORE_SYMBOLS = \
	baby_mlkem768_keypair_derand \
	baby_mlkem768_encaps_derand \
	baby_mlkem768_decaps
PRODUCT_ROOT_SYMBOLS = $(PRODUCT_CORE_SYMBOLS) \
	baby_mlkem768_validate_ek \
	baby_mlkem768_validate_dk \
	baby_mlkem768_encaps_derand_checked \
	baby_mlkem768_decaps_checked \
	baby_mlkem768_clear
PRODUCT_ROOT_FLAGS = $(foreach symbol,$(PRODUCT_ROOT_SYMBOLS),-Wl,--undefined=$(symbol))
ifneq ($(filter __MACH__,$(TARGET_DEFS)),)
# Keep hidden API symbols externally linkable through the Mach-O partial link.
PRODUCT_LINK_FLAGS = -Wl,-keep_private_externs
else
PRODUCT_LINK_FLAGS = $(PRODUCT_LTO_FINAL_FLAGS) $(PRODUCT_ROOT_FLAGS) -Wl,--gc-sections
endif
PRODUCT_SECTION_FLAGS = -ffunction-sections -fdata-sections
PRODUCT_CORE_DEF = -DBABY_MLKEM_DISABLE_INTERNAL_CACHES
BENCH_ITERS ?= 200
BENCH_CT_STRIDE ?= 1088
BENCH_NTT_ITERS ?= 200000
BENCH_KECCAK_ITERS ?= 200000
BENCH_STAGES_ITERS ?= 20000
CORE_ASM_SRCS =
CORE_ASM_DEF =
X86_DECISION_PROFILE := $(shell $(CC) $(CFLAGS) $(ARCH_CFLAGS) -dM -E -x c /dev/null 2>/dev/null | \
	awk '/__x86_64__/ { x=1 } /__ELF__/ { e=1 } /__LP64__/ { l=1 } /__AVX2__/ { a=1 } \
	     /__AVX512F__/ { f=1 } END { if (x && e && l && a) print (f ? "avx512" : "avx2") }')
ifneq ($(X86_DECISION_PROFILE),)
CORE_ASM_SRCS += mlkem_decide_x86.S
CORE_ASM_DEF += -DMLKEM_ENABLE_X86_DECISION_ASM
endif
CORE_AVX2_INV_MONT_ASM_ENABLED := $(shell $(CC) $(CFLAGS) $(ARCH_CFLAGS) -dM -E -x c /dev/null 2>/dev/null | awk '/__x86_64__/ { x = 1 } /__ELF__/ { e = 1 } /__clang__/ { c = 1 } /__AVX2__/ { a = 1 } /__AVX512F__/ { f = 1 } END { if (x && e && c && a && !f) print "yes" }')
ifeq ($(CORE_AVX2_INV_MONT_ASM_ENABLED),yes)
CORE_ASM_SRCS += $(NTT_ROOTS_AVX2_ASM) $(AVX2_SHARED_CONSTANTS_ASM)
CORE_ASM_DEF += -DMLKEM_AVX2_EXTERNAL_INV_MONT \
	-DMLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS
endif
CORE_AVX512VL_ENABLED := $(shell $(CC) $(CFLAGS) $(ARCH_CFLAGS) -dM -E -x c /dev/null 2>/dev/null | awk '/__x86_64__/ { x = 1 } /__ELF__/ { e = 1 } /__AVX512F__/ { f = 1 } /__AVX512VL__/ { v = 1 } END { if (x && e && f && v) print "yes" }')
ifeq ($(CORE_AVX512VL_ENABLED),yes)
CORE_ASM_SRCS += sha3_256_1184_avx512vl.S
CORE_ASM_DEF += -DMLKEM_ENABLE_KECCAK_AVX512VL_ASM
endif
CORE_AVX512_MATRIX_ASM_ENABLED := $(shell $(CC) $(CFLAGS) $(ARCH_CFLAGS) -dM -E -x c /dev/null 2>/dev/null | awk '/__x86_64__/ { x = 1 } /__ELF__/ { e = 1 } /__AVX2__/ { a = 1 } /__AVX512F__/ { f = 1 } /__AVX512DQ__/ { d = 1 } /__AVX512VL__/ { v = 1 } END { if (x && e && a && f && d && v) print "yes" }')
ifeq ($(CORE_AVX512_MATRIX_ASM_ENABLED),yes)
CORE_ASM_SRCS += keccakf8_matrix_avx512.S
CORE_ASM_DEF += -DMLKEM_ENABLE_KECCAKF8_MATRIX_AVX512_ASM
endif
CLANG_NATIVE_AVX512BW_ENABLED := $(shell $(CC) $(CFLAGS) $(ARCH_CFLAGS) -dM -E -x c /dev/null 2>/dev/null | awk '/__x86_64__/ { x = 1 } /__ELF__/ { e = 1 } /__clang__/ { c = 1 } /__AVX2__/ { a = 1 } /__AVX512F__/ { f = 1 } /__AVX512BW__/ { b = 1 } END { if (x && e && c && a && f && b) print "yes" }')
ifeq ($(origin EXTRA_CFLAGS),file)
ifeq ($(CLANG_NATIVE_AVX512BW_ENABLED),yes)
# Native Clang's loop bodies do not need 64-byte alignment; reduce padding
# without overriding an explicit EXTRA_CFLAGS selection.
EXTRA_CFLAGS := $(filter-out -falign-loops=64,$(EXTRA_CFLAGS)) -falign-loops=32
endif
endif
CORE_ASM_OBJS := $(CORE_ASM_SRCS:.S=.o)
PRODUCT_API_OBJ = baby_mlkem_api.product.o
PRODUCT_ASM_OBJS := $(patsubst %.S,%.product.o,$(CORE_ASM_SRCS))
PRODUCT_OBJS := $(PRODUCT_API_OBJ) $(PRODUCT_ASM_OBJS)
# A plain clean may run under a different CPU profile or compiler than the
# preceding build. Remove both object variants for every core assembly source.
CORE_ASM_ALL_SRCS := mlkem_decide_x86.S sha3_256_1184_avx512vl.S \
	keccakf8_matrix_avx512.S $(NTT_ROOTS_AVX2_ASM) $(AVX2_SHARED_CONSTANTS_ASM)
CORE_ASM_CLEAN_OBJS := $(CORE_ASM_ALL_SRCS:.S=.o) $(CORE_ASM_ALL_SRCS:.S=.product.o)
ifeq ($(origin KYBER_FIPS202_CFLAGS), undefined)
ifneq ($(findstring clang,$(notdir $(CC))),)
KYBER_FIPS202_CFLAGS := -O3 -fno-vectorize -fno-slp-vectorize
else
KYBER_FIPS202_CFLAGS := -O2
endif
endif
KYBER_FIPS202X4_CFLAGS ?=
KYBER_KECCAK4X_CFLAGS ?=

AVX2_BACKEND ?= core

ifeq ($(AVX2_BACKEND),upstream)
AVX2_BACKEND_SRCS = $(KY_UP_AVX2_SRCS)
AVX2_BACKEND_DEF = -DUSE_KYBER_UPSTREAM_AVX2_BACKEND
else ifeq ($(AVX2_BACKEND),pqclean)
AVX2_BACKEND_SRCS = $(PQ_AVX2_SRCS)
AVX2_BACKEND_DEF = -DUSE_PQCLEAN_AVX2_BACKEND
else ifeq ($(AVX2_BACKEND),core)
AVX2_BACKEND_SRCS =
AVX2_BACKEND_DEF =
else
$(error Unsupported AVX2_BACKEND='$(AVX2_BACKEND)' (expected 'core', 'pqclean', or 'upstream'))
endif

ifeq ($(AVX2_BACKEND),core)
TEST_FIPS_SRCS =
else
TEST_FIPS_SRCS = $(PQ_FIPS_SRCS)
endif
TEST_SRCS = test.c $(TEST_FIPS_SRCS) $(AVX2_BACKEND_SRCS)
ifeq ($(AVX2_BACKEND),pqclean)
BENCH_FIPS_SRCS = $(PQ_FIPS_SRCS)
else
BENCH_FIPS_SRCS =
endif
BENCH_SRCS = bench.c $(BENCH_FIPS_SRCS) $(AVX2_BACKEND_SRCS)
BENCH_NTT_SRCS = bench_ntt.c
BENCH_KECCAK_SRCS = bench_keccak.c
BENCH_KECCAK_VENDOR_OBJS = bench_keccak_vendor.o $(PQ_AVX2_KECCAK_DIR)/KeccakP-1600-times4-SIMD256.o
BENCH_KECCAK_VENDOR_OBJS += $(CORE_ASM_OBJS)
BENCH_STAGES_SRCS = bench_core_stages.c
ifneq ($(and $(filter __x86_64__,$(TARGET_DEFS)),$(filter __ELF__,$(TARGET_DEFS))),)
BENCH_STAGES_SRCS += bench_keccakf4_avx2.S
else
bench_core_stages.o: CFLAGS += -DBENCH_NO_ASM_HELPER
endif
TEST_OBJS := $(TEST_SRCS:.c=.o)
TEST_OBJS := $(TEST_OBJS:.S=.o)
TEST_OBJS += $(CORE_ASM_OBJS)
BENCH_OBJS := $(BENCH_SRCS:.c=.o)
BENCH_OBJS := $(BENCH_OBJS:.S=.o)
BENCH_OBJS += $(CORE_ASM_OBJS)
BENCH_NTT_OBJS := $(BENCH_NTT_SRCS:.c=.o)
BENCH_NTT_OBJS += $(CORE_ASM_OBJS)
BENCH_KECCAK_OBJS := $(BENCH_KECCAK_SRCS:.c=.o)
BENCH_KECCAK_OBJS += $(CORE_ASM_OBJS)
BENCH_STAGES_OBJS := $(BENCH_STAGES_SRCS:.c=.o)
BENCH_STAGES_OBJS := $(BENCH_STAGES_OBJS:.S=.o)
BENCH_STAGES_OBJS += $(CORE_ASM_OBJS)
OBJS := $(sort $(TEST_OBJS) $(BENCH_OBJS) $(BENCH_NTT_OBJS) $(BENCH_KECCAK_OBJS) $(BENCH_KECCAK_VENDOR_OBJS) $(BENCH_STAGES_OBJS) $(PRODUCT_OBJS) test_product.o $(PRODUCT_TARGET) $(BENCH_PRODUCT_OBJ))
TARGETS := $(TARGET) $(BENCH_TARGET) $(BENCH_NTT_TARGET) $(BENCH_KECCAK_TARGET) $(BENCH_KECCAK_VENDOR_TARGET) $(BENCH_STAGES_TARGET) $(PRODUCT_TEST_TARGET) $(BENCH_PRODUCT_TARGET)
OBJS += bench_checked.o
TARGETS += bench_checkedc

.PHONY: all clean test bench bench-run bench-ntt bench-ntt-run bench-keccak bench-keccak-run bench-keccak-vendor bench-keccak-vendor-run bench-stages bench-stages-run product product-size test-product test-openssl bench-product bench-product-run generate-ntt-roots check-ntt-roots

all: $(TARGET)
$(PQ_FIPS_DIR)/fips202.o: CFLAGS += \
	-I$(PQ_FIPS_DIR) \
	-Dshake128=pq_shake128 \
	-Dshake256=pq_shake256 \
	-Dsha3_256=pq_sha3_256 \
	-Dsha3_512=pq_sha3_512
$(PQ_AVX2_DIR)/%.o: CFLAGS += \
	-I$(PQ_AVX2_DIR) \
	-I$(PQ_AVX2_ROOT) \
	-I$(PQ_AVX2_KECCAK_DIR) \
	-I$(PQ_FIPS_DIR) \
	-mavx2 -mbmi2 -mpopcnt \
	-Dshake128=pq_shake128 \
	-Dshake256=pq_shake256 \
	-Dsha3_256=pq_sha3_256 \
	-Dsha3_512=pq_sha3_512
$(PQ_AVX2_KECCAK_DIR)/%.o: CFLAGS += \
	-I$(PQ_AVX2_KECCAK_DIR) \
	-mavx2 -mbmi2 -mpopcnt
$(PQ_AVX2_ROOT)/randombytes.o: CFLAGS += \
	-I$(PQ_AVX2_ROOT)
$(KY_UP_AVX2_DIR)/%.o: CFLAGS += \
	-I$(KY_UP_AVX2_DIR) \
	-I$(KY_UP_AVX2_KECCAK_DIR) \
	-mavx2 -mbmi2 -mpopcnt \
	-DKYBER_K=3
$(KY_UP_AVX2_KECCAK_DIR)/%.o: CFLAGS += \
	-I$(KY_UP_AVX2_KECCAK_DIR) \
	-mavx2 -mbmi2 -mpopcnt
$(KY_UP_AVX2_DIR)/fips202.o: CFLAGS += $(KYBER_FIPS202_CFLAGS)
$(KY_UP_AVX2_DIR)/fips202x4.o: CFLAGS += $(KYBER_FIPS202X4_CFLAGS)
$(KY_UP_AVX2_KECCAK_DIR)/KeccakP-1600-times4-SIMD256.o: CFLAGS += $(KYBER_KECCAK4X_CFLAGS)
bench.o: CFLAGS += -Wno-unused-function
bench_ntt.o: CFLAGS += -Wno-unused-function
bench_keccak.o: CFLAGS += -Wno-unused-function
bench_keccak_vendor.o: CFLAGS += -Wno-unused-function -DMLKEM_BENCH_VENDOR_KECCAKP
bench_core_stages.o: CFLAGS += -Wno-unused-function
bench.o: CFLAGS += -DBENCH_CT_STRIDE=$(BENCH_CT_STRIDE)
bench_product.o bench_checked.o: CFLAGS += -DBENCH_CT_STRIDE=$(BENCH_CT_STRIDE) -DUSE_BABY_MLKEM_PRODUCT_API -Wno-unused-function
bench_checked.o: CFLAGS += -DBENCH_CHECKED_API
bench.o: CFLAGS += $(AVX2_BACKEND_DEF)
test.o: CFLAGS += $(AVX2_BACKEND_DEF)
test.o: CFLAGS += -Wno-unused-function
test.o bench.o bench_ntt.o bench_keccak.o bench_keccak_vendor.o bench_core_stages.o: CFLAGS += $(CORE_ASM_DEF)
test.o: baby-mlkem.c keccakf1600_avx2.h $(NTT_ROOTS_HEADER) acvp_mlkem768_vectors.h
bench.o: baby-mlkem.c keccakf1600_avx2.h $(NTT_ROOTS_HEADER)
bench_ntt.o: baby-mlkem.c keccakf1600_avx2.h $(NTT_ROOTS_HEADER)
bench_keccak.o: baby-mlkem.c keccakf1600_avx2.h $(NTT_ROOTS_HEADER)
bench_keccak_vendor.o: bench_keccak.c baby-mlkem.c keccakf1600_avx2.h $(NTT_ROOTS_HEADER)
bench_core_stages.o: baby-mlkem.c keccakf1600_avx2.h $(NTT_ROOTS_HEADER)

bench_product.o bench_checked.o: bench.c baby_mlkem_api.h
	$(CC) -c $< -o $@ $(CFLAGS) $(ARCH_CFLAGS)

$(NORMALIZED_API_OBJ): PRODUCT_CORE_DEF += -DBABY_MLKEM_BENCHMARK_CORE_ONLY
$(PRODUCT_API_OBJ) $(NORMALIZED_API_OBJ): baby_mlkem_api.c baby_mlkem_api.h baby-mlkem.c keccakf1600_avx2.h $(NTT_ROOTS_HEADER)
	$(CC) -c $< -o $@ $(CFLAGS) $(ARCH_CFLAGS) $(PRODUCT_SECTION_FLAGS) $(PRODUCT_CORE_DEF) $(CORE_ASM_DEF) -Wno-unused-function
%.product.o: %.S
	$(CC) -c $< -o $@ $(CFLAGS) $(ARCH_CFLAGS) $(ASFLAGS) $(PRODUCT_SECTION_FLAGS)
test_product.o: baby_mlkem_api.h acvp_mlkem768_vectors.h

$(PRODUCT_TARGET): $(PRODUCT_OBJS)
$(NORMALIZED_TARGET): PRODUCT_ROOT_SYMBOLS = $(PRODUCT_CORE_SYMBOLS)
$(NORMALIZED_TARGET): $(NORMALIZED_API_OBJ) $(PRODUCT_ASM_OBJS)
$(PRODUCT_TARGET) $(NORMALIZED_TARGET):
	$(CC) -r -nostdlib $^ -o $@ $(CFLAGS) $(ARCH_CFLAGS) $(PRODUCT_LINK_FLAGS)

$(PRODUCT_TEST_TARGET): test_product.o $(PRODUCT_TARGET)
	$(CC) test_product.o $(PRODUCT_TARGET) -o $(PRODUCT_TEST_TARGET) $(CFLAGS) $(ARCH_CFLAGS)

$(TARGET): $(TEST_OBJS)
	$(CC) $(TEST_OBJS) -o $(TARGET) $(CFLAGS) $(ARCH_CFLAGS)

$(BENCH_TARGET): $(BENCH_OBJS)
	$(CC) $(BENCH_OBJS) -o $(BENCH_TARGET) $(CFLAGS) $(ARCH_CFLAGS)

$(BENCH_PRODUCT_TARGET): $(BENCH_PRODUCT_OBJ) $(PRODUCT_TARGET)
	$(CC) $(BENCH_PRODUCT_OBJ) $(PRODUCT_TARGET) -o $(BENCH_PRODUCT_TARGET) $(CFLAGS) $(ARCH_CFLAGS)

bench_checkedc: bench_checked.o $(PRODUCT_TARGET)
	$(CC) $^ -o $@ $(CFLAGS) $(ARCH_CFLAGS)

$(BENCH_NTT_TARGET): $(BENCH_NTT_OBJS)
	$(CC) $(BENCH_NTT_OBJS) -o $(BENCH_NTT_TARGET) $(CFLAGS) $(ARCH_CFLAGS)

$(BENCH_KECCAK_TARGET): $(BENCH_KECCAK_OBJS)
	$(CC) $(BENCH_KECCAK_OBJS) -o $(BENCH_KECCAK_TARGET) $(CFLAGS) $(ARCH_CFLAGS)

bench_keccak_vendor.o: bench_keccak.c
	$(CC) -c $< -o $@ $(CFLAGS) $(ARCH_CFLAGS)

$(BENCH_KECCAK_VENDOR_TARGET): $(BENCH_KECCAK_VENDOR_OBJS)
	$(CC) $(BENCH_KECCAK_VENDOR_OBJS) -o $(BENCH_KECCAK_VENDOR_TARGET) $(CFLAGS) $(ARCH_CFLAGS)

$(BENCH_STAGES_TARGET): $(BENCH_STAGES_OBJS)
	$(CC) $(BENCH_STAGES_OBJS) -o $(BENCH_STAGES_TARGET) $(CFLAGS) $(ARCH_CFLAGS)

%.o: %.c
	$(CC) -c $< -o $@ $(CFLAGS) $(ARCH_CFLAGS)

%.o: %.S
	$(CC) -c $< -o $@ $(CFLAGS) $(ARCH_CFLAGS) $(ASFLAGS)

generate-ntt-roots:
	@tmp_dir="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmp_dir"' EXIT; \
	$(HOSTCC) -O2 -std=c99 -Wall -Wextra -Werror \
		$(NTT_ROOTS_GENERATOR) -o "$$tmp_dir/generate_ntt_constants"; \
	"$$tmp_dir/generate_ntt_constants" > "$$tmp_dir/$(NTT_ROOTS_HEADER)"; \
	"$$tmp_dir/generate_ntt_constants" --avx2-asm \
		> "$$tmp_dir/$(NTT_ROOTS_AVX2_ASM)"; \
	mv "$$tmp_dir/$(NTT_ROOTS_HEADER)" $(NTT_ROOTS_HEADER); \
	mv "$$tmp_dir/$(NTT_ROOTS_AVX2_ASM)" $(NTT_ROOTS_AVX2_ASM)

$(NTT_ROOTS_HEADER): $(NTT_ROOTS_GENERATOR)
	@$(MAKE) --no-print-directory generate-ntt-roots

$(NTT_ROOTS_AVX2_ASM): $(NTT_ROOTS_GENERATOR) $(NTT_ROOTS_HEADER)
	@if [ ! -f $@ ] || [ $(NTT_ROOTS_GENERATOR) -nt $@ ]; then \
		$(MAKE) --no-print-directory generate-ntt-roots; \
	fi

check-ntt-roots:
	@tmp_dir="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmp_dir"' EXIT; \
	$(HOSTCC) -O2 -std=c99 -Wall -Wextra -Werror \
		$(NTT_ROOTS_GENERATOR) -o "$$tmp_dir/generate_ntt_constants"; \
	"$$tmp_dir/generate_ntt_constants" > "$$tmp_dir/$(NTT_ROOTS_HEADER)"; \
	"$$tmp_dir/generate_ntt_constants" --avx2-asm \
		> "$$tmp_dir/$(NTT_ROOTS_AVX2_ASM)"; \
	if ! cmp -s $(NTT_ROOTS_HEADER) "$$tmp_dir/$(NTT_ROOTS_HEADER)"; then \
		diff -u $(NTT_ROOTS_HEADER) "$$tmp_dir/$(NTT_ROOTS_HEADER)"; \
		exit 1; \
	fi; \
	if ! cmp -s $(NTT_ROOTS_AVX2_ASM) "$$tmp_dir/$(NTT_ROOTS_AVX2_ASM)"; then \
		diff -u $(NTT_ROOTS_AVX2_ASM) "$$tmp_dir/$(NTT_ROOTS_AVX2_ASM)"; \
		exit 1; \
	fi

clean:
	rm -f $(OBJS) $(CORE_ASM_CLEAN_OBJS) $(TARGETS) $(NORMALIZED_TARGET) $(NORMALIZED_API_OBJ) baby_mlkem768_aarch64_checked.o baby_mlkem768_x86_fenced.o

test: $(TARGET)
	./$(TARGET)

product: $(PRODUCT_TARGET)

.PHONY: verify-x86-decision verify-x86-keccak
X86_PROOF_ARTIFACTS = $(PRODUCT_TARGET) $(PRODUCT_TEST_TARGET) $(BENCH_PRODUCT_TARGET) bench_checkedc $(NORMALIZED_TARGET)
verify-x86-decision: $(X86_PROOF_ARTIFACTS)
	python3 -B proof/x86/check.py "$(X86_DECISION_PROFILE)" $^

verify-x86-keccak: $(X86_PROOF_ARTIFACTS)
	python3 -B proof/x86/check_keccak.py "$(X86_DECISION_PROFILE)" $^

.PHONY: verify-x86-path verify-x86-fenced test-x86-fenced
verify-x86-path: $(PRODUCT_TEST_TARGET) $(BENCH_PRODUCT_TARGET) bench_checkedc
	python3 -B proof/x86/check_path.py regular $(CC) $(CFLAGS) $(ARCH_CFLAGS)

test-x86-fenced: $(PRODUCT_TARGET)
verify-x86-fenced test-x86-fenced: test_product.o $(BENCH_PRODUCT_OBJ) bench_checked.o
	ARCH_CFLAGS="$(ARCH_CFLAGS)" python3 -B proof/x86/check_path.py \
	    $(if $(filter test-x86-fenced,$@),test,fenced) $(CC) $(CFLAGS) $(ARCH_CFLAGS)

# Recheck the exact machine code on every build of this separate ELF profile.
.PHONY: product-aarch64-checked test-aarch64-checked
product-aarch64-checked:
	python3 -B proof/aarch64/build.py

test-aarch64-checked:
	python3 -B proof/aarch64/build.py --test

product-size: $(PRODUCT_TARGET)
	@printf "compiler=%s\n" "$(CC)"
	@printf "arch_cflags=%s\n" "$(ARCH_CFLAGS)"
ifneq ($(filter __MACH__,$(TARGET_DEFS)),)
	@printf "artifact_file_bytes=%s\n" "$$(stat -f %z $(PRODUCT_TARGET))"
	@size -m $(PRODUCT_TARGET)
else
	./scripts/measure_product_size.sh $(PRODUCT_TARGET)
endif

test-product: $(PRODUCT_TEST_TARGET)
	./$(PRODUCT_TEST_TARGET)

# Optional interoperability check against an installed OpenSSL >= 3.5.
test-openssl: $(PRODUCT_TARGET)
	@set -e; tmp_dir="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmp_dir"' EXIT; \
	$(CC) $(CFLAGS) $(ARCH_CFLAGS) -I. \
		$(if $(OPENSSL_INSTALL_PREFIX),-I"$(OPENSSL_INSTALL_PREFIX)/include") \
		scripts/test_openssl_interop.c scripts/goal_size_openssl_adapter.c \
		$(PRODUCT_TARGET) $(if $(OPENSSL_INSTALL_PREFIX),"$(OPENSSL_INSTALL_PREFIX)/lib/libcrypto.a",-lcrypto) \
		-ldl -lpthread -o "$$tmp_dir/test_openssl"; \
	"$$tmp_dir/test_openssl"

bench: $(BENCH_TARGET)

bench-product: $(BENCH_PRODUCT_TARGET)

.PHONY: bench-checked
bench-checked: bench_checkedc

.PHONY: print-bench-flags
print-bench-flags:
	@printf 'opt=%s\nextra=%s\n' "$(OPT_CFLAGS)" "$(EXTRA_CFLAGS)"

bench-product-run: $(BENCH_PRODUCT_TARGET)
	./$(BENCH_PRODUCT_TARGET) $(BENCH_ITERS)

bench-run: $(BENCH_TARGET)
	./$(BENCH_TARGET) $(BENCH_ITERS)

bench-ntt: $(BENCH_NTT_TARGET)

bench-ntt-run: $(BENCH_NTT_TARGET)
	./$(BENCH_NTT_TARGET) $(BENCH_NTT_ITERS)

bench-keccak: $(BENCH_KECCAK_TARGET)

bench-keccak-run: $(BENCH_KECCAK_TARGET)
	./$(BENCH_KECCAK_TARGET) $(BENCH_KECCAK_ITERS)

bench-keccak-vendor: $(BENCH_KECCAK_VENDOR_TARGET)

bench-keccak-vendor-run: $(BENCH_KECCAK_VENDOR_TARGET)
	./$(BENCH_KECCAK_VENDOR_TARGET) $(BENCH_KECCAK_ITERS)

bench-stages: $(BENCH_STAGES_TARGET)

bench-stages-run: $(BENCH_STAGES_TARGET)
	./$(BENCH_STAGES_TARGET) $(BENCH_STAGES_ITERS)
