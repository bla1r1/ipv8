CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Iinclude -Itools
BUILD := build
TEST_BIN := $(BUILD)/test_ipv8_core
CTL_BIN := $(BUILD)/ipv8ctl
KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all test module module-clean clean

all: $(TEST_BIN) $(CTL_BIN)

$(TEST_BIN): tests/test_ipv8_core.c tools/ipv8_core.c tools/ipv8_core.h include/uapi/linux/ipv8.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_ipv8_core.c tools/ipv8_core.c

$(CTL_BIN): tools/ipv8ctl.c tools/ipv8_core.c tools/ipv8_core.h include/uapi/linux/ipv8.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tools/ipv8ctl.c tools/ipv8_core.c

test: $(TEST_BIN) $(CTL_BIN)
	./$(TEST_BIN)
	./$(CTL_BIN) addr parse 127.0.0.1-10.0.0.1/24
	./$(CTL_BIN) addr parse 64512-192.0.2.1

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel modules

module-clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel clean

clean:
	rm -rf $(BUILD)
