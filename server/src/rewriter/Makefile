# Rewriter library and fixture tests. Uses the UCRT64 g++ on PATH.
CXX := g++
CXXFLAGS := -std=c++20 -Wall -Wextra -Wpedantic -Werror -O3 -I.

SRCS := charset.cpp url.cpp css.cpp html.cpp rewriter.cpp
TEST_SRC := ../../tests/rewriter/test_rewriter.cpp
TARGET := rewriter_tests.exe

ifeq ($(OS),Windows_NT)
SHELL := cmd.exe
.SHELLFLAGS := /c
endif

.PHONY: all test clean

all: $(TARGET)

$(TARGET): $(SRCS) rewriter.hpp charset.hpp url.hpp css.hpp html.hpp ascii.hpp $(TEST_SRC)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRCS) $(TEST_SRC)

test: $(TARGET)
ifeq ($(OS),Windows_NT)
	.\$(TARGET)
else
	./$(TARGET)
endif

clean:
ifeq ($(OS),Windows_NT)
	-del /Q $(TARGET)
else
	rm -f $(TARGET)
endif
