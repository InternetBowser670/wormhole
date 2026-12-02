# Build and run the address-guard tests.
ifeq ($(OS),Windows_NT)
CXX := C:/msys64/ucrt64/bin/g++.exe
RUN := $(TARGET)
else
CXX := g++
RUN := ./$(TARGET)
endif
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -pedantic
CPPFLAGS := -I.

TARGET := guard_test.exe
SRCS := guard.cpp ../../tests/guard/guard_test.cpp

.RECIPEPREFIX := >

.PHONY: test clean

test: $(TARGET)
>$(RUN)

$(TARGET): $(SRCS) guard.hpp
>$(CXX) $(CXXFLAGS) $(CPPFLAGS) -o $(TARGET) $(SRCS)

clean:
>-del /Q $(TARGET)
