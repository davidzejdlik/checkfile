CC       ?= cc
CFLAGS   ?= -O3 -Wall -Wextra -Werror=implicit-function-declaration
PREFIX   ?= $(HOME)/.local
BINDIR   := $(PREFIX)/bin
TARGET   := checkfile
SRC      := src/checkfile.c
B3_DIR   := third_party/blake3
XXH_DIR  := third_party/xxhash
OBJDIR   := build/obj

UNAME_S := $(shell uname -s)
UNAME_M := $(shell uname -m)

ifeq ($(UNAME_S),Darwin)
  PLATFORM_CFLAGS  := -march=native -Wno-deprecated-declarations
  PLATFORM_LDFLAGS := -pthread
else
  PLATFORM_CFLAGS  := -march=native
  PLATFORM_LDFLAGS := -pthread -lcrypto
endif

THIRD_FLAGS := -O3 -w

BASE_SRCS := \
	$(B3_DIR)/blake3.c \
	$(B3_DIR)/blake3_dispatch.c \
	$(B3_DIR)/blake3_portable.c \
	$(XXH_DIR)/xxhash.c \
	$(XXH_DIR)/xxhash_dispatch_wrap.c

.PHONY: all universal install uninstall test clean

all: $(TARGET)

$(TARGET): $(SRC) src/blake3_par.c src/blake3_par.h $(BASE_SRCS)
	@mkdir -p $(OBJDIR)
	$(CC) $(CFLAGS) $(PLATFORM_CFLAGS) -c $(SRC) -o $(OBJDIR)/checkfile.o
	$(CC) -O3 -w -c src/blake3_par.c -o $(OBJDIR)/blake3_par.o
	$(CC) $(THIRD_FLAGS) -c $(B3_DIR)/blake3.c -o $(OBJDIR)/blake3.o
	$(CC) $(THIRD_FLAGS) -c $(B3_DIR)/blake3_dispatch.c -o $(OBJDIR)/blake3_dispatch.o
	$(CC) $(THIRD_FLAGS) -c $(B3_DIR)/blake3_portable.c -o $(OBJDIR)/blake3_portable.o
	$(CC) $(THIRD_FLAGS) -c $(XXH_DIR)/xxhash.c -o $(OBJDIR)/xxhash.o
	$(CC) $(THIRD_FLAGS) -c $(XXH_DIR)/xxhash_dispatch_wrap.c -o $(OBJDIR)/xxhash_dispatch_wrap.o
ifeq ($(filter $(UNAME_M),arm64 aarch64),$(UNAME_M))
	$(CC) $(THIRD_FLAGS) -DBLAKE3_USE_NEON=1 -c $(B3_DIR)/blake3_neon.c -o $(OBJDIR)/blake3_neon.o
	$(CC) $(OBJDIR)/checkfile.o $(OBJDIR)/blake3_par.o $(OBJDIR)/blake3.o $(OBJDIR)/blake3_dispatch.o $(OBJDIR)/blake3_portable.o $(OBJDIR)/blake3_neon.o $(OBJDIR)/xxhash.o $(OBJDIR)/xxhash_dispatch_wrap.o -o $(TARGET) $(PLATFORM_LDFLAGS)
else ifeq ($(filter $(UNAME_M),x86_64 amd64),$(UNAME_M))
	$(CC) $(THIRD_FLAGS) -msse2 -c $(B3_DIR)/blake3_sse2.c -o $(OBJDIR)/blake3_sse2.o
	$(CC) $(THIRD_FLAGS) -msse4.1 -c $(B3_DIR)/blake3_sse41.c -o $(OBJDIR)/blake3_sse41.o
	$(CC) $(THIRD_FLAGS) -mavx2 -c $(B3_DIR)/blake3_avx2.c -o $(OBJDIR)/blake3_avx2.o
	$(CC) $(THIRD_FLAGS) -mavx512f -mavx512vl -c $(B3_DIR)/blake3_avx512.c -o $(OBJDIR)/blake3_avx512.o
	$(CC) $(OBJDIR)/checkfile.o $(OBJDIR)/blake3_par.o $(OBJDIR)/blake3.o $(OBJDIR)/blake3_dispatch.o $(OBJDIR)/blake3_portable.o $(OBJDIR)/blake3_sse2.o $(OBJDIR)/blake3_sse41.o $(OBJDIR)/blake3_avx2.o $(OBJDIR)/blake3_avx512.o $(OBJDIR)/xxhash.o $(OBJDIR)/xxhash_dispatch_wrap.o -o $(TARGET) $(PLATFORM_LDFLAGS)
else
	$(CC) $(OBJDIR)/checkfile.o $(OBJDIR)/blake3_par.o $(OBJDIR)/blake3.o $(OBJDIR)/blake3_dispatch.o $(OBJDIR)/blake3_portable.o $(OBJDIR)/xxhash.o $(OBJDIR)/xxhash_dispatch_wrap.o -o $(TARGET) $(PLATFORM_LDFLAGS)
endif

universal: $(SRC) src/blake3_par.c src/blake3_par.h $(BASE_SRCS)
ifeq ($(UNAME_S),Darwin)
	@mkdir -p build/arm64 build/x86_64
	clang -O3 -arch arm64 -Wall -Wextra -Werror=implicit-function-declaration -Wno-deprecated-declarations -c $(SRC) -o build/arm64/checkfile.o
	clang -O3 -arch arm64 -w -DBLAKE3_USE_NEON=1 -c src/blake3_par.c -o build/arm64/blake3_par.o
	clang -O3 -arch arm64 -w -DBLAKE3_USE_NEON=1 -c $(B3_DIR)/blake3.c -o build/arm64/blake3.o
	clang -O3 -arch arm64 -w -DBLAKE3_USE_NEON=1 -c $(B3_DIR)/blake3_dispatch.c -o build/arm64/blake3_dispatch.o
	clang -O3 -arch arm64 -w -DBLAKE3_USE_NEON=1 -c $(B3_DIR)/blake3_portable.c -o build/arm64/blake3_portable.o
	clang -O3 -arch arm64 -w -DBLAKE3_USE_NEON=1 -c $(B3_DIR)/blake3_neon.c -o build/arm64/blake3_neon.o
	clang -O3 -arch arm64 -w -c $(XXH_DIR)/xxhash.c -o build/arm64/xxhash.o
	clang -O3 -arch arm64 -w -c $(XXH_DIR)/xxhash_dispatch_wrap.c -o build/arm64/xxhash_dispatch_wrap.o
	clang -O3 -arch arm64 -pthread build/arm64/*.o -o $(TARGET)-arm64
	clang -O3 -arch x86_64 -Wall -Wextra -Werror=implicit-function-declaration -Wno-deprecated-declarations -c $(SRC) -o build/x86_64/checkfile.o
	clang -O3 -arch x86_64 -w -c src/blake3_par.c -o build/x86_64/blake3_par.o
	clang -O3 -arch x86_64 -w -c $(B3_DIR)/blake3.c -o build/x86_64/blake3.o
	clang -O3 -arch x86_64 -w -c $(B3_DIR)/blake3_dispatch.c -o build/x86_64/blake3_dispatch.o
	clang -O3 -arch x86_64 -w -c $(B3_DIR)/blake3_portable.c -o build/x86_64/blake3_portable.o
	clang -O3 -arch x86_64 -w -msse2 -c $(B3_DIR)/blake3_sse2.c -o build/x86_64/blake3_sse2.o
	clang -O3 -arch x86_64 -w -msse4.1 -c $(B3_DIR)/blake3_sse41.c -o build/x86_64/blake3_sse41.o
	clang -O3 -arch x86_64 -w -mavx2 -c $(B3_DIR)/blake3_avx2.c -o build/x86_64/blake3_avx2.o
	clang -O3 -arch x86_64 -w -mavx512f -mavx512vl -c $(B3_DIR)/blake3_avx512.c -o build/x86_64/blake3_avx512.o
	clang -O3 -arch x86_64 -w -c $(XXH_DIR)/xxhash.c -o build/x86_64/xxhash.o
	clang -O3 -arch x86_64 -w -c $(XXH_DIR)/xxhash_dispatch_wrap.c -o build/x86_64/xxhash_dispatch_wrap.o
	clang -O3 -arch x86_64 -pthread build/x86_64/*.o -o $(TARGET)-x86_64
	lipo -create -output $(TARGET) $(TARGET)-arm64 $(TARGET)-x86_64
	rm -rf $(TARGET)-arm64 $(TARGET)-x86_64 build/arm64 build/x86_64
else
	@echo "Universal binary target is macOS-only." && exit 1
endif

install: $(TARGET)
	mkdir -p "$(BINDIR)"
	ln -sf "$(CURDIR)/$(TARGET)" "$(BINDIR)/$(TARGET)"
	@echo "Installed symlink: $(BINDIR)/$(TARGET) -> $(CURDIR)/$(TARGET)"

uninstall:
	rm -f "$(BINDIR)/$(TARGET)"

test: $(TARGET)
	bash tests/test.sh "$(CURDIR)/$(TARGET)"

clean:
	rm -rf $(TARGET) $(TARGET)-arm64 $(TARGET)-x86_64 *.o build
