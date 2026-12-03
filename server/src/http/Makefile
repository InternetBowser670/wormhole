CXX := g++
BUILD := build

ifeq ($(OS),Windows_NT)
EXE := .exe
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O2 -I.. -I../guard -I../jar -I../rewriter
LDLIBS := -lsqlite3 -lws2_32 -lcrypt32 -lssl -lcrypto -pthread
PY := python
AUTH_BIN := ../auth/auth_check.exe
else
EXE :=
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O2 -pipe -I.. -I../guard -I../jar -I../rewriter
LDLIBS := -lsqlite3 -pthread -lssl -lcrypto
PY := python3
AUTH_BIN := ../auth/auth_test
endif

vpath %.cpp . ../auth ../proxy ../guard ../jar ../store ../meter ../rewriter ../session

NAMES := main api_http dashboard_http version upstream oauth_http auth proxy guard jar db meter charset css html rewriter url session
OBJS := $(addprefix $(BUILD)/,$(addsuffix .o,$(NAMES)))
DEPS := $(OBJS:.o=.d)

.PHONY: all test clean

all: wormhole$(EXE)

$(BUILD):
ifeq ($(OS),Windows_NT)
	if not exist $(BUILD) mkdir $(BUILD)
else
	mkdir -p $(BUILD)
endif

$(BUILD)/%.o: %.cpp Makefile | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

wormhole$(EXE): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJS) $(LDLIBS)

-include $(DEPS)

test: wormhole$(EXE)
	$(PY) ../../tests/proxy/proxy_test.py wormhole$(EXE)
	$(MAKE) -C ../auth test
	$(PY) ../../tests/auth/auth_test.py wormhole$(EXE) $(AUTH_BIN)
	$(PY) ../../tests/demo/free_demo_test.py wormhole$(EXE) $(AUTH_BIN)
	$(PY) ../../tests/v1/v1_api_test.py wormhole$(EXE)

clean:
ifeq ($(OS),Windows_NT)
	if exist wormhole.exe del /Q wormhole.exe
	if exist $(BUILD) rmdir /S /Q $(BUILD)
else
	rm -f wormhole wormhole.next
	rm -rf $(BUILD)
endif
