# SPDX-License-Identifier: Apache-2.0
# Invoked by check_path.py with an isolated working directory.
include Makefile
.PHONY: assemble-fenced
FENCE_ASM := $(foreach file,$(CORE_ASM_SRCS),$(work)/$(file:.S=.s))
$(work)/%.s: %.S
	$(CC) -E -P $(CFLAGS) $(ARCH_CFLAGS) $(CORE_ASM_DEF) $< -o $@
assemble-fenced: $(FENCE_ASM)
	$(CC) -S baby_mlkem_api.c -o $(work)/api.s $(CFLAGS) $(ARCH_CFLAGS) -fno-lto \
	    $(PRODUCT_SECTION_FLAGS) $(PRODUCT_CORE_DEF) $(CORE_ASM_DEF) -Wno-unused-function
	python3 -B proof/x86/fence.py $(work) $(CC) $(work)/api.s $(FENCE_ASM)
	$(CC) -r -nostdlib $(work)/api.o $(FENCE_ASM:.s=.o) -o $(work)/fenced.o \
	    $(PRODUCT_ROOT_FLAGS) -Wl,--gc-sections
