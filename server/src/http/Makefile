CXX := g++
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O2 -I.. -I../guard -I../jar -I../rewriter

SRCS := main.cpp upstream.cpp oauth_http.cpp ../auth/auth.cpp ../proxy/proxy.cpp ../guard/guard.cpp ../jar/jar.cpp ../store/db.cpp ../meter/meter.cpp ../rewriter/charset.cpp ../rewriter/css.cpp ../rewriter/html.cpp ../rewriter/rewriter.cpp ../rewriter/url.cpp

ifeq ($(OS),Windows_NT)
EXE := .exe
LDLIBS := -lsqlite3 -lws2_32 -lcrypt32 -lssl -lcrypto -pthread
PY := python
AUTH_BIN := ../auth/auth_check.exe
else
EXE :=
LDLIBS := -lsqlite3 -pthread -lssl -lcrypto
PY := python3
AUTH_BIN := ../auth/auth_test
endif

.PHONY: all test clean

all: wormhole$(EXE)

wormhole$(EXE): $(SRCS) version.hpp
	$(CXX) $(CXXFLAGS) -o $@ $(SRCS) $(LDLIBS)

test: wormhole$(EXE)
	$(PY) ../../tests/proxy/proxy_test.py wormhole$(EXE)
	$(MAKE) -C ../auth test
	$(PY) ../../tests/auth/auth_test.py wormhole$(EXE) $(AUTH_BIN)

clean:
ifeq ($(OS),Windows_NT)
	if exist wormhole.exe del /Q wormhole.exe
else
	rm -f wormhole
endif
