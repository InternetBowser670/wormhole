CXX := g++
BUILD := build

ifeq ($(OS),Windows_NT)
BIN := $(BUILD)/session_check.exe
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O2 -I..
LDLIBS := -lcrypto -lws2_32 -lcrypt32
else
BIN := $(BUILD)/session_test
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O2 -pipe -I..
LDLIBS := -lcrypto
endif

.PHONY: all test clean

all: $(BIN)

$(BUILD):
ifeq ($(OS),Windows_NT)
	if not exist $(BUILD) mkdir $(BUILD)
else
	mkdir -p $(BUILD)
endif

$(BUILD)/session.o: session.cpp session.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c session.cpp -o $(BUILD)/session.o

$(BUILD)/session_test.o: ../../tests/session/session_test.cpp session.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c ../../tests/session/session_test.cpp -o $(BUILD)/session_test.o

$(BIN): $(BUILD)/session.o $(BUILD)/session_test.o
	$(CXX) $(CXXFLAGS) -o $(BIN) $(BUILD)/session.o $(BUILD)/session_test.o $(LDLIBS)

test: $(BIN)
	$(BIN)

clean:
ifeq ($(OS),Windows_NT)
	if exist $(BUILD) rmdir /S /Q $(BUILD)
else
	rm -rf $(BUILD)
endif
