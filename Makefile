FTLC ?= ftlc
PREFIX ?= $(HOME)/.local
INCLUDES = -DPTLS_HAVE_LOG=0 -DPTLS_MINICRYPTO_HAVE_X25519MLKEM768=1 -Iinclude -Isrc -Ibuild/mbedtls/include -Ibuild/blake3/c \
           -DMBEDTLS_USER_CONFIG_FILE='"mbed_config.h"' -Ibuild/generated -Ibuild/quic \
           -Ibuild/picotls/include -Ibuild/sodium/src/libsodium/include/sodium
FLAGS = -Wall -Wextra -Werror -std=c++23
OBJECTS = build/tls.o build/transport.o build/traversal.o build/qad.o build/address.o build/relay.o build/relay_link.o build/discovery.o build/async.o build/router.o build/monitor.o build/custom.o build/interfaces.o
C_TESTS = retirement reordering
NATIVE_TESTS = unit concurrency sessions streams lifecycle $(C_TESTS) paths async hooks monitor custom config
PEERS = peer relays discovery

.PHONY: all check check-consumer test reference install clean FORCE
all: build/libiroh.a build/echo

build/.compiler: FORCE
	@mkdir -p build
	@"$(FTLC)" --version > $@.tmp
	@if cmp -s $@ $@.tmp; then rm $@.tmp; else mv $@.tmp $@; fi

build/NOTICES: tools/sources.sh tools/picoquic.patch tools/picotls.patch
	bash tools/sources.sh

build/.deps: build/.compiler build/NOTICES tools/deps.sh tools/compile.sh src/mbed_config.h src/dependency-warnings.h
	FTLC="$(FTLC)" bash tools/deps.sh ftlc
	touch $@

build/%.o: src/%.cpp include/iroh.hpp src/tls.hpp src/relay.hpp src/relay_link.hpp src/discovery.hpp src/net.hpp src/traversal.hpp src/qad.hpp src/monitor.hpp src/custom.hpp build/.deps
	FTLC="$(FTLC)" bash tools/compile.sh $(FLAGS) $(INCLUDES) -include src/dependency-warnings.h $< -o $@

build/libiroh.a: $(OBJECTS) build/.deps
	rm -f $@
	$(AR) rcs $@ build/objects/*.o $(OBJECTS)

build/echo: examples/echo.cpp build/libiroh.a
	$(FTLC) $(FLAGS) -Iinclude $< -Lbuild -liroh -o $@

build/%: tests/%.cpp build/libiroh.a
	$(FTLC) $(FLAGS) -Iinclude $< -Lbuild -liroh -o $@

$(addprefix build/,$(C_TESTS)): build/%: tests/%.c build/libiroh.a
	$(FTLC) -Wall -Wextra -Werror $(INCLUDES) -include src/dependency-warnings.h $< -Lbuild -liroh -o $@

check: $(addprefix build/,$(NATIVE_TESTS))
	@set -e; for test in $^; do ./$$test; done

reference:
	CARGO_PROFILE_DEV_DEBUG=0 cargo build --locked --manifest-path tests/reference/Cargo.toml --target-dir tests/reference/target

check-consumer: build/echo
	FTLC="$(FTLC)" python3 tests/consumer.py

test: check check-consumer $(addprefix build/,$(PEERS)) reference
	python3 -B tests/relays.py
	python3 tests/interop.py
	python3 -B tests/discovery.py

build/cpp-iroh.pc: tools/cpp-iroh.pc.in build/.compiler
	@{ printf 'ftlc=%s\n' "$$(cat build/.compiler)"; cat $<; } > $@

install: build/libiroh.a build/cpp-iroh.pc
	install -Dm644 include/iroh.hpp "$(DESTDIR)$(PREFIX)/include/iroh.hpp"
	install -Dm644 $< "$(DESTDIR)$(PREFIX)/lib/libiroh.a"
	install -Dm644 build/cpp-iroh.pc "$(DESTDIR)$(PREFIX)/lib/pkgconfig/cpp-iroh.pc"
	install -Dm644 build/NOTICES "$(DESTDIR)$(PREFIX)/share/cpp-iroh/NOTICES"

clean:
	rm -rf build tests/reference/target

CHECKOUT = build/reference/target/debug/iroh-reference
RELEASE = build/reference/target/release/iroh-reference
.PHONY: test-checkout reference-checkout test-nat test-churn
reference-checkout:
	bash tests/checkout.sh

test-checkout: check $(addprefix build/,$(PEERS)) reference-checkout
	IROH_REFERENCE="$(CHECKOUT)" python3 -B tests/relays.py
	IROH_REFERENCE="$(CHECKOUT)" python3 tests/interop.py
	IROH_REFERENCE="$(CHECKOUT)" python3 -B tests/discovery.py

test-nat: build/peer reference-checkout
	IROH_REFERENCE="$(CHECKOUT)" python3 -B tests/nat.py

test-churn: build/relay_churn reference-checkout
	IROH_REFERENCE="$(CHECKOUT)" python3 -B tests/relays.py --churn

.PHONY: bench reference-release test-impaired
reference-release:
	bash tests/checkout.sh --release

bench: build/bench reference-release
	IROH_REFERENCE="$(RELEASE)" python3 -B tests/bench.py $(BENCH_ARGS)

test-impaired: build/bench reference-release
	IROH_REFERENCE="$(RELEASE)" python3 -B tests/impaired.py

.PHONY: build-asan build-tsan test-asan test-tsan test-installed test-recovery
build-asan build-tsan: build/NOTICES
	$(MAKE) -f tests/sanitize.mk MODE=$(@:build-%=%) binaries

test-asan: build-asan
test-tsan: build-tsan
test-asan test-tsan: reference-checkout
	$(MAKE) -f tests/sanitize.mk MODE=$(@:test-%=%) run-sanitized

test-installed: build/echo reference-checkout
	FTLC="$(FTLC)" IROH_REFERENCE="$(CHECKOUT)" python3 -Bu tests/consumer.py --full

test-recovery: build/peer build-asan reference-checkout
	ASAN_OPTIONS=halt_on_error=1:exitcode=86 UBSAN_OPTIONS=halt_on_error=1:exitcode=86 \
	    IROH_REFERENCE="$(CHECKOUT)" python3 -Bu tests/recovery.py

.PHONY: verify
verify: build/NOTICES reference reference-checkout
	$(MAKE) reference-release
	python3 -B tests/test_report.py
	FTLC="$(FTLC)" python3 -Bu tests/verify.py
