CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Iinclude -Itools
BUILD := build
BIN := $(BUILD)/test_ipv8_core
KDIR ?= /lib/modules/$(shell uname -r)/build

.PHONY: all test module module-clean clean

all: $(BIN)

$(BIN): tests/test_ipv8_core.c tools/ipv8_core.c tools/ipv8_core.h include/uapi/linux/ipv8.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_ipv8_core.c tools/ipv8_core.c

test: $(BIN)
	./$(BIN)

module:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel modules

module-clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/kernel clean

clean:
	rm -rf $(BUILD)
