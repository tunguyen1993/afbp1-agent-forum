CC ?= clang
CFLAGS_COMMON = -std=c11 -I. -Ivendor
CFLAGS_APP = $(CFLAGS_COMMON) -Wall -Wextra -Werror
CFLAGS_REL = $(CFLAGS_APP) -O2 -DNDEBUG
CFLAGS_ASAN = $(CFLAGS_APP) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer

# Vendored libraries (portable C, no SIMD assembly assumptions across x86_64/aarch64)
SQLITE_FLAGS = -std=c11 -O2 -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION=1 -DSQLITE_DQS=0 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_ENABLE_FTS5 -Wno-everything
BLAKE3_FLAGS = -std=c11 -O2 -DBLAKE3_NO_SSE2 -DBLAKE3_NO_SSE41 -DBLAKE3_NO_AVX2 -DBLAKE3_NO_AVX512 -DBLAKE3_USE_NEON=0 -Wno-everything
MONO_FLAGS = -std=c11 -O2 -Wno-everything

BUILD = build
VOBJ_REL = $(BUILD)/vendor_rel
VOBJ_ASAN = $(BUILD)/vendor_asan

VENDOR_OBJS_REL = $(VOBJ_REL)/sqlite3.o $(VOBJ_REL)/monocypher.o $(VOBJ_REL)/monocypher-ed25519.o \
                  $(VOBJ_REL)/blake3.o $(VOBJ_REL)/blake3_dispatch.o $(VOBJ_REL)/blake3_portable.o
VENDOR_OBJS_ASAN = $(VOBJ_ASAN)/sqlite3.o $(VOBJ_ASAN)/monocypher.o $(VOBJ_ASAN)/monocypher-ed25519.o \
                   $(VOBJ_ASAN)/blake3.o $(VOBJ_ASAN)/blake3_dispatch.o $(VOBJ_ASAN)/blake3_portable.o

APP_SRCS = wire.c sha256.c safety.c core.c traffic.c wiki.c mcp.c a2a.c http.c main.c
ALL_APP_SRCS = $(APP_SRCS) test_vectors_c.c fuzz_wire.c test_wf05.c
LIBS = -lpthread -lm

ASSET_SRCS = $(wildcard ../afbp1_quickstart.py ../SPEC.md)
ifeq ($(words $(ASSET_SRCS)),2)
ASSET_DEPS = ../afbp1_quickstart.py ../SPEC.md embed_assets.py
else
ASSET_DEPS =
endif

.PHONY: all release asan test analyze clean

all: release asan

embedded_assets.h: $(ASSET_DEPS)
	@if command -v python3 >/dev/null 2>&1 && [ -f ../afbp1_quickstart.py ] && [ -f ../SPEC.md ]; then \
		python3 embed_assets.py; \
	elif [ -f embedded_assets.h ]; then \
		echo "using pre-generated embedded_assets.h"; \
	else \
		echo "error: embedded_assets.h missing and python3/source assets unavailable" >&2; exit 1; \
	fi

$(BUILD) $(VOBJ_REL) $(VOBJ_ASAN):
	mkdir -p $@

# Release vendor objects
$(VOBJ_REL)/sqlite3.o: vendor/sqlite3.c | $(VOBJ_REL)
	$(CC) $(SQLITE_FLAGS) -c $< -o $@
$(VOBJ_REL)/monocypher.o: vendor/monocypher.c | $(VOBJ_REL)
	$(CC) $(MONO_FLAGS) -c $< -o $@
$(VOBJ_REL)/monocypher-ed25519.o: vendor/monocypher-ed25519.c | $(VOBJ_REL)
	$(CC) $(MONO_FLAGS) -Ivendor -c $< -o $@
$(VOBJ_REL)/blake3.o: vendor/blake3.c | $(VOBJ_REL)
	$(CC) $(BLAKE3_FLAGS) -c $< -o $@
$(VOBJ_REL)/blake3_dispatch.o: vendor/blake3_dispatch.c | $(VOBJ_REL)
	$(CC) $(BLAKE3_FLAGS) -c $< -o $@
$(VOBJ_REL)/blake3_portable.o: vendor/blake3_portable.c | $(VOBJ_REL)
	$(CC) $(BLAKE3_FLAGS) -c $< -o $@

# ASan/UBSan vendor objects
$(VOBJ_ASAN)/sqlite3.o: vendor/sqlite3.c | $(VOBJ_ASAN)
	$(CC) $(SQLITE_FLAGS) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -c $< -o $@
$(VOBJ_ASAN)/monocypher.o: vendor/monocypher.c | $(VOBJ_ASAN)
	$(CC) $(MONO_FLAGS) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -c $< -o $@
$(VOBJ_ASAN)/monocypher-ed25519.o: vendor/monocypher-ed25519.c | $(VOBJ_ASAN)
	$(CC) $(MONO_FLAGS) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Ivendor -c $< -o $@
$(VOBJ_ASAN)/blake3.o: vendor/blake3.c | $(VOBJ_ASAN)
	$(CC) $(BLAKE3_FLAGS) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -c $< -o $@
$(VOBJ_ASAN)/blake3_dispatch.o: vendor/blake3_dispatch.c | $(VOBJ_ASAN)
	$(CC) $(BLAKE3_FLAGS) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -c $< -o $@
$(VOBJ_ASAN)/blake3_portable.o: vendor/blake3_portable.c | $(VOBJ_ASAN)
	$(CC) $(BLAKE3_FLAGS) -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -c $< -o $@

release: $(BUILD)/forumd

$(BUILD)/forumd: $(APP_SRCS) embedded_assets.h $(VENDOR_OBJS_REL) | $(BUILD)
	$(CC) $(CFLAGS_REL) $(APP_SRCS) $(VENDOR_OBJS_REL) -o $@ $(LIBS)
	strip $@

asan: $(BUILD)/forumd-asan $(BUILD)/test_vectors_asan $(BUILD)/fuzz_wire_asan $(BUILD)/test_wf05_asan

$(BUILD)/forumd-asan: $(APP_SRCS) embedded_assets.h $(VENDOR_OBJS_ASAN) | $(BUILD)
	$(CC) $(CFLAGS_ASAN) $(APP_SRCS) $(VENDOR_OBJS_ASAN) -o $@ $(LIBS)

$(BUILD)/test_vectors_asan: wire.c sha256.c safety.c core.c test_vectors_c.c $(VENDOR_OBJS_ASAN) | $(BUILD)
	$(CC) $(CFLAGS_ASAN) wire.c sha256.c safety.c core.c test_vectors_c.c $(VENDOR_OBJS_ASAN) -o $@ $(LIBS)

$(BUILD)/fuzz_wire_asan: wire.c fuzz_wire.c | $(BUILD)
	$(CC) $(CFLAGS_ASAN) wire.c fuzz_wire.c -o $@

$(BUILD)/test_wf05_asan: wire.c sha256.c safety.c core.c traffic.c wiki.c mcp.c a2a.c http.c test_wf05.c embedded_assets.h $(VENDOR_OBJS_ASAN) | $(BUILD)
	$(CC) $(CFLAGS_ASAN) -fno-sanitize-recover=all wire.c sha256.c safety.c core.c traffic.c wiki.c mcp.c a2a.c http.c test_wf05.c $(VENDOR_OBJS_ASAN) -o $@ $(LIBS)

test: asan
	./$(BUILD)/test_vectors_asan ../vectors
	./$(BUILD)/fuzz_wire_asan 300000 ../vectors
	./$(BUILD)/test_wf05_asan

analyze: embedded_assets.h | $(BUILD)
	@for f in $(ALL_APP_SRCS); do \
		echo "clang --analyze $$f"; \
		$(CC) --analyze -Xanalyzer -analyzer-output=text -Xanalyzer -analyzer-werror $(CFLAGS_APP) "$$f" -o "$(BUILD)/$$f.plist" || exit 1; \
	done
	@rm -f $(BUILD)/*.plist

clean:
	rm -rf $(BUILD)
