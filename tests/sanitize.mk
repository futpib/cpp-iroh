# Keep instrumented Clang objects and executables separate from the FTLC archive.
include Makefile

DIR := build/sanitizers/$(MODE)
ifeq ($(MODE),asan)
SAN := address,undefined
else ifeq ($(MODE),tsan)
SAN := thread
else
$(error MODE must be asan or tsan)
endif
SANFLAGS := -g -O1 -fno-omit-frame-pointer -fsanitize=$(SAN) -ffunction-sections -fdata-sections -pthread
COMPILE := $(SANFLAGS) $(INCLUDES) -MMD -MP -c
LIB_OBJECTS := $(patsubst build/%.o,$(DIR)/%.o,$(OBJECTS))
TEST_OBJECTS := $(addprefix $(DIR)/test-,$(addsuffix .o,$(NATIVE_TESTS) $(PEERS)))
APPS := $(addprefix $(DIR)/,$(NATIVE_TESTS) $(PEERS))

.PHONY: binaries run-sanitized
binaries: $(APPS)

$(DIR)/libdeps.a: build/NOTICES tools/deps.sh src/mbed_config.h tests/sanitize.mk
	bash tools/deps.sh $(MODE)
	rm -f $@
	$(AR) rcs $@ $(DIR)/deps/*.o

$(DIR):
	mkdir -p $@

$(LIB_OBJECTS) $(TEST_OBJECTS): tests/sanitize.mk Makefile build/NOTICES | $(DIR)

$(DIR)/%.o: src/%.cpp
	clang++ -std=c++23 $(COMPILE) $< -o $@

$(DIR)/test-%.o: tests/%.cpp
	clang++ -std=c++23 $(COMPILE) $< -o $@

$(DIR)/test-%.o: tests/%.c
	clang $(COMPILE) $< -o $@

$(APPS): $(DIR)/%: $(DIR)/test-%.o $(LIB_OBJECTS) $(DIR)/libdeps.a
	clang++ $(SANFLAGS) -Wl,--gc-sections $^ -o $@

-include $(LIB_OBJECTS:.o=.d) $(TEST_OBJECTS:.o=.d)

run-sanitized: export ASAN_OPTIONS = halt_on_error=1:exitcode=86
run-sanitized: export UBSAN_OPTIONS = halt_on_error=1:exitcode=86
run-sanitized: export TSAN_OPTIONS = halt_on_error=1:exitcode=86
run-sanitized: export IROH_TEST_BIN_DIR = $(DIR)
run-sanitized: export IROH_REFERENCE = $(CHECKOUT)
run-sanitized:
	@set -e; for test in $(NATIVE_TESTS); do $(DIR)/$$test; done
	python3 -B tests/relays.py
	python3 -B tests/interop.py
	python3 -B tests/discovery.py
	python3 -B tests/nat.py
