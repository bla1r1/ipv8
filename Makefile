# SPDX-License-Identifier: GPL-2.0
CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Wshadow -Wstrict-prototypes -Iinclude -Itools -Iuserspace
BUILD := build
TEST_BIN := $(BUILD)/test_ipv8_core
US_TEST_BIN := $(BUILD)/test_userspace
CTL_BIN := $(BUILD)/ipv8ctl
DNS8D_BIN := $(BUILD)/dns8d
XLATE8D_BIN := $(BUILD)/xlate8d
BGP8D_BIN := $(BUILD)/bgp8d
DHCP8D_BIN := $(BUILD)/dhcp8d
VM_PKT_BIN := $(BUILD)/test_vm_packets
VM_E2E_BIN := $(BUILD)/test_vm_e2e
KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all test vm-test vm-e2e module module-clean clean

all: $(TEST_BIN) $(US_TEST_BIN) $(CTL_BIN) $(DNS8D_BIN) $(XLATE8D_BIN) $(BGP8D_BIN) $(DHCP8D_BIN) $(VM_PKT_BIN) $(VM_E2E_BIN)

$(TEST_BIN): tests/test_ipv8_core.c tools/ipv8_core.c tools/ipv8_core.h include/uapi/linux/ipv8.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_ipv8_core.c tools/ipv8_core.c

$(US_TEST_BIN): tests/test_userspace.c userspace/dns8_core.c userspace/xlate8_core.c userspace/bgp8_core.c userspace/dhcp8_core.c tools/ipv8_core.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_userspace.c userspace/dns8_core.c userspace/xlate8_core.c userspace/bgp8_core.c userspace/dhcp8_core.c tools/ipv8_core.c

$(CTL_BIN): tools/ipv8ctl.c tools/ipv8_core.c tools/ipv8_core.h include/uapi/linux/ipv8.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tools/ipv8ctl.c tools/ipv8_core.c

$(DNS8D_BIN): userspace/dns8d.c userspace/dns8_core.c tools/ipv8_core.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ userspace/dns8d.c userspace/dns8_core.c tools/ipv8_core.c

$(XLATE8D_BIN): userspace/xlate8d.c userspace/xlate8_core.c userspace/nl8.c tools/ipv8_core.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ userspace/xlate8d.c userspace/xlate8_core.c userspace/nl8.c tools/ipv8_core.c

$(BGP8D_BIN): userspace/bgp8d.c userspace/bgp8_core.c userspace/nl8.c tools/ipv8_core.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ userspace/bgp8d.c userspace/bgp8_core.c userspace/nl8.c tools/ipv8_core.c

$(DHCP8D_BIN): userspace/dhcp8d.c userspace/dhcp8_core.c tools/ipv8_core.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ userspace/dhcp8d.c userspace/dhcp8_core.c tools/ipv8_core.c

$(VM_PKT_BIN): tests/test_vm_packets.c tools/ipv8_core.c tools/ipv8_core.h include/uapi/linux/ipv8.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_vm_packets.c tools/ipv8_core.c

$(VM_E2E_BIN): tests/test_vm_e2e.c include/uapi/linux/ipv8.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_vm_e2e.c

test: $(TEST_BIN) $(US_TEST_BIN) $(CTL_BIN)
	./$(TEST_BIN)
	./$(US_TEST_BIN)
	./$(CTL_BIN) addr parse 127.0.0.1-10.0.0.1/24
	./$(CTL_BIN) addr parse 64512-192.0.2.1

vm-test: all module
	bash tests/run_vm_test.sh

vm-e2e: all module
	bash tests/run_vm_e2e.sh

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel W=1 modules

module-clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel clean

clean:
	rm -rf $(BUILD)
