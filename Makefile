CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -Iinclude -Itools
BUILD := build
BIN := $(BUILD)/test_ipv8_core

.PHONY: all test clean

all: $(BIN)

$(BIN): tests/test_ipv8_core.c tools/ipv8_core.c tools/ipv8_core.h include/uapi/linux/ipv8.h
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -o $@ tests/test_ipv8_core.c tools/ipv8_core.c

test: $(BIN)
	./$(BIN)

clean:
	rm -rf $(BUILD)
