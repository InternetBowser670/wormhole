CXX := g++
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O2 -I..

# may_start is the shipped meter function. Link it; do not reimplement it.
SRCS := auth.cpp ../meter/meter.cpp ../store/db.cpp ../../tests/auth/auth_test.cpp

ifeq ($(OS),Windows_NT)
# This name runs under the local application-control policy. auth_test.exe does not.
BIN := auth_check.exe
LDLIBS := -lsqlite3 -lssl -lcrypto -lws2_32 -lcrypt32 -pthread
else
BIN := auth_test
LDLIBS := -lsqlite3 -lssl -lcrypto -pthread
endif

.PHONY: all test clean

all: $(BIN)

$(BIN): $(SRCS)
	$(CXX) $(CXXFLAGS) -o $@ $(SRCS) $(LDLIBS)

test: $(BIN)
ifeq ($(OS),Windows_NT)
	auth_check.exe ..\..\tests\auth\fixtures
else
	./auth_test ../../tests/auth/fixtures
endif

clean:
ifeq ($(OS),Windows_NT)
	if exist auth_check.exe del /Q auth_check.exe
else
	rm -f auth_test
endif
