# v2-tunnel-relay benchmark.
# Optimization flags match the release wormhole binary in server/src/http/Makefile:
#   -std=c++20 -Wall -Wextra -Werror -O3 -flto
# plus the same include roots (-I.. -I../guard -I../jar -I../rewriter from server/src/http)
# and pg_config --includedir when it exists.

CXX := g++
BUILD := build
HTTP := ../../server/src/http
SRC := ../../server/src
PGINC := $(shell pg_config --includedir 2>/dev/null)

CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O3 -flto \
	-I$(HTTP) -I$(SRC) -I$(SRC)/guard -I$(SRC)/jar -I$(SRC)/rewriter \
	$(if $(strip $(PGINC)),-I$(PGINC))

ifeq ($(OS),Windows_NT)
EXE := .exe
LDLIBS := -lpq -lsqlite3 -lws2_32 -lcrypt32 -ldnsapi -lssl -lcrypto -pthread
else
EXE :=
LDLIBS := -lpq -lsqlite3 -pthread -lssl -lcrypto
endif

OBJS := \
	$(BUILD)/tunnel_http.o \
	$(BUILD)/upstream.o \
	$(BUILD)/h2.o \
	$(BUILD)/inflate.o \
	$(BUILD)/egress.o \
	$(BUILD)/version.o \
	$(BUILD)/proxy.o \
	$(BUILD)/custom_domain.o \
	$(BUILD)/tunnel.o \
	$(BUILD)/forwarded.o \
	$(BUILD)/guard.o \
	$(BUILD)/jar.o \
	$(BUILD)/db.o \
	$(BUILD)/meter.o \
	$(BUILD)/charset.o \
	$(BUILD)/css.o \
	$(BUILD)/html.o \
	$(BUILD)/rewriter.o \
	$(BUILD)/url.o

.PHONY: all clean run

all: v2-tunnel-relay$(EXE)

v2-tunnel-relay$(EXE): relay_bench.cpp $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ relay_bench.cpp $(OBJS) $(LDLIBS)

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/version_gen.hpp: ../../site/lib/release.ts | $(BUILD)
	python -c "import pathlib, re, sys; m = re.search(r'^\s*version:\s*\x22([^\x22]+)\x22', pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'), re.M); assert m, 'version not found'; pathlib.Path(sys.argv[2]).write_text('#pragma once\n#define WORMHOLE_VERSION \x22' + m.group(1) + '\x22\n', encoding='utf-8')" ../../site/lib/release.ts $@

$(BUILD)/version.o: $(HTTP)/version.cpp $(HTTP)/version.hpp $(BUILD)/version_gen.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -I$(BUILD) -MMD -MP -c $(HTTP)/version.cpp -o $@

$(BUILD)/tunnel_http.o: $(HTTP)/tunnel_http.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/upstream.o: $(HTTP)/upstream.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/h2.o: $(HTTP)/h2.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/inflate.o: $(HTTP)/inflate.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/egress.o: $(HTTP)/egress.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/proxy.o: $(SRC)/proxy/proxy.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/custom_domain.o: $(SRC)/proxy/custom_domain.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/tunnel.o: $(SRC)/proxy/tunnel.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/forwarded.o: $(SRC)/proxy/forwarded.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/guard.o: $(SRC)/guard/guard.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/jar.o: $(SRC)/jar/jar.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/db.o: $(SRC)/store/db.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/meter.o: $(SRC)/meter/meter.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/charset.o: $(SRC)/rewriter/charset.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/css.o: $(SRC)/rewriter/css.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/html.o: $(SRC)/rewriter/html.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/rewriter.o: $(SRC)/rewriter/rewriter.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/url.o: $(SRC)/rewriter/url.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

run: v2-tunnel-relay$(EXE)
	./v2-tunnel-relay$(EXE)

clean:
	rm -rf $(BUILD) v2-tunnel-relay v2-tunnel-relay.exe

-include $(OBJS:.o=.d)
