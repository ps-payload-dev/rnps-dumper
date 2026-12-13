PS5_SDK ?= /opt/ps-payload-sdk/ps5
PS4_SDK ?= /opt/ps-payload-sdk/ps4
PS5_HOST ?= ps5
PS4_HOST ?= ps4
ELFLDR_PORT ?= 9021

CFLAGS := -Wall -Werror -O2 -Isource
LIBS := -lkernel_sys
SOURCES := source/dumper.c source/rnps.c
HEADERS := source/rnps.h
OUT := bin

all: $(OUT)/rnps-dumper-ps5.elf $(OUT)/rnps-dumper-ps4.elf

$(OUT):
	mkdir -p $(OUT)

$(OUT)/rnps-dumper-ps5.elf: $(SOURCES) $(HEADERS) | $(OUT)
	$(PS5_SDK)/bin/prospero-clang $(CFLAGS) -o $@ $(SOURCES) $(LIBS)

$(OUT)/rnps-dumper-ps4.elf: $(SOURCES) $(HEADERS) | $(OUT)
	$(PS4_SDK)/bin/orbis-clang $(CFLAGS) -DRNPS_PS4 -o $@ $(SOURCES) $(LIBS)

run-ps5: $(OUT)/rnps-dumper-ps5.elf
	$(PS5_SDK)/bin/prospero-deploy -h $(PS5_HOST) -p $(ELFLDR_PORT) $<

run-ps4: $(OUT)/rnps-dumper-ps4.elf
	$(PS4_SDK)/bin/orbis-deploy -h $(PS4_HOST) -p $(ELFLDR_PORT) $<

clean:
	rm -rf $(OUT)

.PHONY: all run-ps5 run-ps4 clean
