# Build and run the cookie jar tests. No sockets, no third-party libraries.
# On Windows the exe is written to TEMP. This worktree refuses to start a binary placed in it.
CXX ?= g++
CXXFLAGS ?= -std=c++20 -Wall -Wextra -Werror -pedantic -O3 -I.
SRC := jar.cpp
HDR := jar.hpp
TEST_SRC := ../../tests/jar/jar_test.cpp
ifeq ($(OS),Windows_NT)
TEMP_DIR := $(subst \,/,$(TEMP))
TEST_BIN := $(if $(TEMP_DIR),$(TEMP_DIR)/wormhole-jar-test.exe,jar_test.exe)
else
TEST_BIN := ./jar_test
endif

.PHONY: test clean

test: $(TEST_BIN)
	"$(TEST_BIN)"

$(TEST_BIN): $(SRC) $(HDR) $(TEST_SRC)
	$(CXX) $(CXXFLAGS) -o "$(TEST_BIN)" $(SRC) $(TEST_SRC)

clean:
	-cmd /c del /q "$(subst /,\,$(TEST_BIN))"
