OPENSSL_CFLAGS ?= $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS ?= $(shell pkg-config --libs openssl 2>/dev/null)
CC ?= cc
CFLAGS ?= -O2 -g
WARNINGS := -Wall -Wextra -Werror -Wformat=2 -Wconversion -Wshadow
HARDENING := -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=3
LDFLAGS_SO := -shared -Wl,-z,defs -Wl,-z,relro,-z,now -Wl,--no-undefined
TARGET := lifox-oqs-accel.so

.PHONY: all clean test
all: $(TARGET)

$(TARGET): lifox_oqs_accel.c
	$(CC) $(CFLAGS) $(WARNINGS) $(HARDENING) $(OPENSSL_CFLAGS) \
		$(LDFLAGS_SO) $(LDFLAGS) -o $@ $< $(OPENSSL_LIBS) -lcrypto

clean:
	rm -f $(TARGET)

test: $(TARGET)
	./test-provider.sh ./$(TARGET)
