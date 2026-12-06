CXX := g++
BUILD := build

ifeq ($(OS),Windows_NT)
BIN := x402_check.exe
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O3 -I.. $(if $(strip $(shell pg_config --includedir 2>/dev/null)),-I$(shell pg_config --includedir 2>/dev/null))
LDLIBS := -lpq -lsqlite3 -lcrypto -lws2_32 -lcrypt32 -pthread
else
BIN := x402_test
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O3 -pipe -I.. $(if $(strip $(shell pg_config --includedir 2>/dev/null)),-I$(shell pg_config --includedir 2>/dev/null))
LDLIBS := -lpq -lsqlite3 -lcrypto -pthread
endif

vpath %.cpp . ../store ../../tests/x402

NAMES := x402 db x402_test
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
	x402_check.exe
else
	./x402_test
endif

clean:
ifeq ($(OS),Windows_NT)
	if exist x402_check.exe del /Q x402_check.exe
	if exist $(BUILD) rmdir /S /Q $(BUILD)
else
	rm -f x402_test
	rm -rf $(BUILD)
endif
