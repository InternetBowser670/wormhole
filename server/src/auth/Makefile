CXX := g++
BUILD := build

ifeq ($(OS),Windows_NT)
# This name runs under the local application-control policy. auth_test.exe does not.
BIN := auth_check.exe
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O3 -I.. $(if $(strip $(shell pg_config --includedir 2>/dev/null)),-I$(shell pg_config --includedir 2>/dev/null))
LDLIBS := -lpq -lsqlite3 -lssl -lcrypto -lws2_32 -lcrypt32 -pthread
else
BIN := auth_test
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O3 -pipe -I.. $(if $(strip $(shell pg_config --includedir 2>/dev/null)),-I$(shell pg_config --includedir 2>/dev/null))
LDLIBS := -lpq -lsqlite3 -lssl -lcrypto -pthread
endif

vpath %.cpp . ../meter ../store ../../tests/auth

NAMES := auth meter db auth_test
OBJS := $(addprefix $(BUILD)/,$(addsuffix .o,$(NAMES)))
DEPS := $(OBJS:.o=.d)

.PHONY: all test clean

all: $(BIN)

$(BUILD):
ifeq ($(OS),Windows_NT)
	if not exist $(BUILD) mkdir $(BUILD)
else
	mkdir -p $(BUILD)
endif

$(BUILD)/%.o: %.cpp Makefile | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BIN): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJS) $(LDLIBS)

-include $(DEPS)

test: $(BIN)
ifeq ($(OS),Windows_NT)
	auth_check.exe ..\..\tests\auth\fixtures
else
	./auth_test ../../tests/auth/fixtures
endif

clean:
ifeq ($(OS),Windows_NT)
	if exist auth_check.exe del /Q auth_check.exe
	if exist $(BUILD) rmdir /S /Q $(BUILD)
else
	rm -f auth_test
	rm -rf $(BUILD)
endif
