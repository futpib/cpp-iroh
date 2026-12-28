FTLC ?= ftlc
PREFIX ?= $(HOME)/.local
INCLUDES = -Iinclude -Ibuild/generated -Ibuild/ngtcp2/lib/includes -Ibuild/ngtcp2/crypto/includes \
           -Ibuild/picotls/include -Ibuild/sodium/src/libsodium/include/sodium
FLAGS = -Wall -Wno-padding -std=c++23
OBJECTS = build/tls.o build/transport.o build/address.o

.PHONY: all check test reference install clean
all: build/libiroh.a build/echo

build/.deps: tools/deps.sh
	FTLC="$(FTLC)" bash tools/deps.sh
	touch $@

build/%.o: src/%.cpp include/iroh.hpp src/tls.hpp build/.deps
	$(FTLC) $(FLAGS) $(INCLUDES) -c $< -o $@

build/libiroh.a: $(OBJECTS) build/.deps
	rm -f $@
	$(AR) rcs $@ build/objects/*.o $(OBJECTS)

build/echo: examples/echo.cpp build/libiroh.a
	$(FTLC) $(FLAGS) -Iinclude $< -Lbuild -liroh -o $@

build/%: tests/%.cpp build/libiroh.a
	$(FTLC) $(FLAGS) -Iinclude $< -Lbuild -liroh -o $@

check: build/unit
	./build/unit

reference:
	CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --manifest-path tests/reference/Cargo.toml

test: check build/peer reference
	python3 tests/interop.py

install: build/libiroh.a
	install -Dm644 include/iroh.hpp "$(DESTDIR)$(PREFIX)/include/iroh.hpp"
	install -Dm644 $< "$(DESTDIR)$(PREFIX)/lib/libiroh.a"
	install -Dm644 build/NOTICES "$(DESTDIR)$(PREFIX)/share/cpp-iroh/NOTICES"

clean:
	rm -rf build tests/reference/target
