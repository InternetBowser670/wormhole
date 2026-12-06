# Build and run the address-guard tests.
ifeq ($(OS),Windows_NT)
CXX := C:/msys64/ucrt64/bin/g++.exe
else
CXX := g++
endif
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -pedantic -O3
CPPFLAGS := -I.

TARGET := guard_test.exe
SRCS := guard.cpp ../../tests/guard/guard_test.cpp

# := expands now. TARGET has to be set first, or Linux runs "./" and make
# reports permission denied.
ifeq ($(OS),Windows_NT)
RUN := $(TARGET)
else
RUN := ./$(TARGET)
endif

.RECIPEPREFIX := >

.PHONY: test clean

test: $(TARGET)
>$(RUN)

$(TARGET): $(SRCS) guard.hpp
>$(CXX) $(CXXFLAGS) $(CPPFLAGS) -o $(TARGET) $(SRCS)

clean:
>-del /Q $(TARGET)
