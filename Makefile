CC       ?= cc
CFLAGS   ?= -O3 -Wall -Wextra -Werror=implicit-function-declaration
PREFIX   ?= $(HOME)/.local
BINDIR   := $(PREFIX)/bin
TARGET   := checkfile
SRC      := src/checkfile.c

UNAME_S := $(shell uname -s)

ifeq ($(UNAME_S),Darwin)
  PLATFORM_CFLAGS  := -march=native -Wno-deprecated-declarations
  PLATFORM_LDFLAGS := -pthread
else
  PLATFORM_CFLAGS  := -march=native
  PLATFORM_LDFLAGS := -pthread -lcrypto
endif

.PHONY: all universal install uninstall test clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(PLATFORM_CFLAGS) $(SRC) -o $(TARGET) $(PLATFORM_LDFLAGS)

universal: $(SRC)
ifeq ($(UNAME_S),Darwin)
	clang -O3 -arch arm64  -Wall -Wextra -Wno-deprecated-declarations -pthread $(SRC) -o $(TARGET)-arm64
	clang -O3 -arch x86_64 -Wall -Wextra -Wno-deprecated-declarations -pthread $(SRC) -o $(TARGET)-x86_64
	lipo -create -output $(TARGET) $(TARGET)-arm64 $(TARGET)-x86_64
	rm -f $(TARGET)-arm64 $(TARGET)-x86_64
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
	rm -f $(TARGET) $(TARGET)-arm64 $(TARGET)-x86_64 *.o
