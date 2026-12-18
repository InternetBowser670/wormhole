CXX := g++
BUILD := build

ifeq ($(OS),Windows_NT)
EXE := .exe
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O3 -flto -I.. -I../guard -I../jar -I../rewriter $(if $(strip $(shell pg_config --includedir 2>/dev/null)),-I$(shell pg_config --includedir 2>/dev/null))
LDLIBS := -lpq -lsqlite3 -lws2_32 -lcrypt32 -ldnsapi -lssl -lcrypto -pthread
PY := python
AUTH_BIN := ../auth/auth_check.exe
FWD_RUN := $(BUILD)\forwarded_test.exe
CD_RUN := $(BUILD)\custom_domain_test.exe
EG_RUN := $(BUILD)\egress_test.exe
H2_RUN := $(BUILD)\h2_inflate_test.exe
TUN_RUN := $(BUILD)\tunnel_test.exe
RB_RUN := $(BUILD)\remote_browser_test.exe
else
EXE :=
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O3 -flto -pipe -I.. -I../guard -I../jar -I../rewriter $(if $(strip $(shell pg_config --includedir 2>/dev/null)),-I$(shell pg_config --includedir 2>/dev/null))
LDLIBS := -lpq -lsqlite3 -pthread -lssl -lcrypto
PY := python3
AUTH_BIN := ../auth/auth_test
FWD_RUN := ./$(BUILD)/forwarded_test
CD_RUN := ./$(BUILD)/custom_domain_test
EG_RUN := ./$(BUILD)/egress_test
H2_RUN := ./$(BUILD)/h2_inflate_test
TUN_RUN := ./$(BUILD)/tunnel_test
RB_RUN := ./$(BUILD)/remote_browser_test
endif
LDLIBS += -lz

vpath %.cpp . ../auth ../proxy ../guard ../jar ../store ../meter ../rewriter ../session ../x402

NAMES := main api_http dashboard_http domain_verify x402_facilitator tunnel_http tunnel_mux remote_http remote_chromium remote_egress_proxy version config upstream h2 inflate egress oauth_http auth proxy forwarded custom_domain tunnel remote_browser guard jar db meter charset css html rewriter url session x402
OBJS := $(addprefix $(BUILD)/,$(addsuffix .o,$(NAMES)))
DEPS := $(OBJS:.o=.d)
RELEASE_FILE := ../../../site/lib/release.ts
VERSION_GEN := $(BUILD)/version_gen.hpp
FLAGS_STAMP := $(BUILD)/.cxxflags

.PHONY: all test clean FORCE

all: wormhole$(EXE)

$(BUILD):
ifeq ($(OS),Windows_NT)
	if not exist $(BUILD) mkdir $(BUILD)
else
	mkdir -p $(BUILD)
endif

# Only update .cxxflags when CXX or CXXFLAGS actually changes so adding a source file or test
# target to Makefile never forces a full rebuild of every unchanged .o on single-vCPU deploy hosts.
$(FLAGS_STAMP): FORCE | $(BUILD)
ifeq ($(OS),Windows_NT)
	@$(PY) -c "import pathlib, sys; p = pathlib.Path(sys.argv[1]); s = sys.argv[2]; (not p.exists() or p.read_text(encoding='utf-8') != s) and p.write_text(s, encoding='utf-8')" $@ "$(CXX) $(CXXFLAGS)"
else
	@printf '%s\n' '$(CXX) $(CXXFLAGS)' > $@.tmp; \
	if cmp -s $@ $@.tmp 2>/dev/null; then rm -f $@.tmp; else mv $@.tmp $@; fi
endif

$(VERSION_GEN): $(RELEASE_FILE) | $(BUILD)
ifeq ($(OS),Windows_NT)
	$(PY) -c "import pathlib, re, sys; m = re.search(r'^\s*version:\s*\x22([^\x22]+)\x22', pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'), re.M); assert m, 'version not found'; pathlib.Path(sys.argv[2]).write_text('#pragma once\n#define WORMHOLE_VERSION \x22' + m.group(1) + '\x22\n', encoding='utf-8')" $(RELEASE_FILE) $@
else
	@ver="$$(sed -n 's/^[[:space:]]*version:[[:space:]]*"\([^"]*\)".*/\1/p' $(RELEASE_FILE) | head -n 1)"; \
	test -n "$$ver" || { echo "could not read version from $(RELEASE_FILE)" >&2; exit 1; }; \
	printf '#pragma once\n#define WORMHOLE_VERSION "%s"\n' "$$ver" > $@
endif

$(BUILD)/version.o: version.cpp version.hpp $(VERSION_GEN) $(FLAGS_STAMP) | $(BUILD)
	$(CXX) $(CXXFLAGS) -I$(BUILD) -MMD -MP -c $< -o $@

$(BUILD)/%.o: %.cpp $(FLAGS_STAMP) | $(BUILD)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

wormhole$(EXE): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJS) $(LDLIBS)

-include $(DEPS)

$(BUILD)/forwarded_test$(EXE): $(BUILD)/forwarded.o ../../tests/proxy/forwarded_test.cpp ../proxy/forwarded.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) ../../tests/proxy/forwarded_test.cpp $(BUILD)/forwarded.o -o $@

$(BUILD)/custom_domain_test$(EXE): $(BUILD)/custom_domain.o $(BUILD)/forwarded.o $(BUILD)/charset.o $(BUILD)/css.o $(BUILD)/html.o $(BUILD)/rewriter.o $(BUILD)/url.o $(BUILD)/db.o ../../tests/proxy/custom_domain_test.cpp ../proxy/custom_domain.hpp ../rewriter/rewriter.hpp ../rewriter/url.hpp ../store/db.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) ../../tests/proxy/custom_domain_test.cpp $(BUILD)/custom_domain.o $(BUILD)/forwarded.o $(BUILD)/charset.o $(BUILD)/css.o $(BUILD)/html.o $(BUILD)/rewriter.o $(BUILD)/url.o $(BUILD)/db.o -o $@ $(LDLIBS)

$(BUILD)/egress_test$(EXE): $(BUILD)/egress.o ../../tests/proxy/egress_test.cpp egress.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) ../../tests/proxy/egress_test.cpp $(BUILD)/egress.o -o $@

$(BUILD)/h2_inflate_test$(EXE): $(BUILD)/h2.o $(BUILD)/inflate.o ../../tests/proxy/h2_inflate_test.cpp h2.hpp inflate.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) ../../tests/proxy/h2_inflate_test.cpp $(BUILD)/h2.o $(BUILD)/inflate.o -o $@

$(BUILD)/tunnel_test$(EXE): $(BUILD)/tunnel.o ../../tests/proxy/tunnel_test.cpp ../proxy/tunnel.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) ../../tests/proxy/tunnel_test.cpp $(BUILD)/tunnel.o -o $@

$(BUILD)/remote_browser_test$(EXE): $(BUILD)/remote_browser.o ../../tests/proxy/remote_browser_test.cpp ../proxy/remote_browser.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) ../../tests/proxy/remote_browser_test.cpp $(BUILD)/remote_browser.o -o $@

test: wormhole$(EXE) $(BUILD)/forwarded_test$(EXE) $(BUILD)/custom_domain_test$(EXE) $(BUILD)/egress_test$(EXE) $(BUILD)/h2_inflate_test$(EXE) $(BUILD)/tunnel_test$(EXE) $(BUILD)/remote_browser_test$(EXE)
	$(FWD_RUN)
	$(CD_RUN)
	$(EG_RUN)
	$(H2_RUN)
	$(TUN_RUN)
	$(RB_RUN)
	$(MAKE) -C ../rewriter test
	$(MAKE) -C ../x402 test
	$(PY) ../../tests/proxy/proxy_test.py wormhole$(EXE)
	$(MAKE) -C ../auth test
	$(PY) ../../tests/auth/auth_test.py wormhole$(EXE) $(AUTH_BIN)
	$(PY) ../../tests/demo/free_demo_test.py wormhole$(EXE) $(AUTH_BIN)
	$(PY) ../../tests/v1/v1_api_test.py wormhole$(EXE)
	$(PY) ../../tests/lb/drain_test.py wormhole$(EXE)
	$(PY) ../../tests/lb/lb_shared_state_test.py wormhole$(EXE)
	$(PY) ../../tests/proxy/custom_domain_test.py wormhole$(EXE)
	$(PY) ../../tests/proxy/egress_test.py wormhole$(EXE)
	$(PY) ../../tests/x402/x402_test.py wormhole$(EXE)
	$(PY) ../../tests/x402/trial_test.py wormhole$(EXE)
	$(PY) ../../tests/proxy/tunnel_test.py wormhole$(EXE)
	$(PY) ../../tests/proxy/remote_chromium_test.py wormhole$(EXE)

clean:
ifeq ($(OS),Windows_NT)
	if exist wormhole.exe del /Q wormhole.exe
	if exist $(BUILD) rmdir /S /Q $(BUILD)
else
	rm -f wormhole wormhole.next
	rm -rf $(BUILD)
endif
