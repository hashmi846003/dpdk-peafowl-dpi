APP := ndpi-anomaly-detector
SRC := src/main.c
BUILD_DIR := build
BIN := $(BUILD_DIR)/$(APP)

CC ?= gcc
PKG_CONFIG ?= pkg-config

# ---- nDPI paths ----
NDPI_INC ?= /usr/local/include
NDPI_LIBDIR ?= /usr/local/lib
NDPI_LDFLAGS ?= -lndpi

PCAP_LDFLAGS ?= -lpcap

PKG_CFLAGS := $(shell $(PKG_CONFIG) --cflags libndpi libpcap 2>/dev/null)
PKG_LIBS := $(shell $(PKG_CONFIG) --libs libndpi libpcap 2>/dev/null)

CFLAGS ?= -O2 -g -Wall -Wextra -std=gnu11 $(PKG_CFLAGS) -I$(NDPI_INC)
LDFLAGS ?= $(PKG_LIBS) -L$(NDPI_LIBDIR) $(NDPI_LDFLAGS) $(PCAP_LDFLAGS)

all: $(BIN)

$(BIN): $(SRC)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $(BIN) $(SRC) $(LDFLAGS)

clean:
	rm -rf $(BUILD_DIR)

test:
	@if [ -z "$(TEST_PCAP)" ]; then echo "Set TEST_PCAP=/path/to/file.pcap"; exit 2; fi
	@chmod +x test/smoke_test.sh
	@TEST_PCAP="$(TEST_PCAP)" ./test/smoke_test.sh

.PHONY: all clean test

