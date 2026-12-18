
PS5_PAYLOAD_SDK ?= /opt/ps-payload-sdk/ps5
PS4_PAYLOAD_SDK ?= /opt/ps-payload-sdk/ps4
PS5_HOST ?= ps5
PS4_HOST ?= ps4
ELFLDR_PORT ?= 9021

CFLAGS := -Wall -Werror -O2 -Isource
LIBS := -lkernel_sys
SOURCES := source/dumper.c source/rnps.c source/self.c source/io.c source/sha256.c
HEADERS := source/rnps.h source/self.h source/io.h source/sha256.h
OUT := bin

all: $(OUT)/rnps-dumper-ps5.elf $(OUT)/rnps-dumper-ps4.elf

$(OUT):
	mkdir -p $(OUT)

$(OUT)/rnps-dumper-ps5.elf: $(SOURCES) source/self-prospero.c $(HEADERS) | $(OUT)
	$(PS5_PAYLOAD_SDK)/bin/prospero-clang $(CFLAGS) -o $@ $(SOURCES) source/self-prospero.c $(LIBS)

$(OUT)/rnps-dumper-ps4.elf: $(SOURCES) source/self-orbis.c $(HEADERS) | $(OUT)
	$(PS4_PAYLOAD_SDK)/bin/orbis-clang $(CFLAGS) -DRNPS_PS4 -o $@ $(SOURCES) source/self-orbis.c $(LIBS)

run-ps5: $(OUT)/rnps-dumper-ps5.elf
	$(PS5_PAYLOAD_SDK)/bin/prospero-deploy -h $(PS5_HOST) -p $(ELFLDR_PORT) $<

run-ps4: $(OUT)/rnps-dumper-ps4.elf
	$(PS4_PAYLOAD_SDK)/bin/orbis-deploy -h $(PS4_HOST) -p $(ELFLDR_PORT) $<

clean:
	rm -rf $(OUT)

.PHONY: all run-ps5 run-ps4 clean
