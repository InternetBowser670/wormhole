# Build and run the address-guard tests with the UCRT64 g++.
CXX := C:/msys64/ucrt64/bin/g++.exe
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -pedantic
CPPFLAGS := -I.

TARGET := guard_test.exe
SRCS := guard.cpp ../../tests/guard/guard_test.cpp

.RECIPEPREFIX := >

.PHONY: test clean

test: $(TARGET)
>$(TARGET)

$(TARGET): $(SRCS) guard.hpp
>$(CXX) $(CXXFLAGS) $(CPPFLAGS) -o $(TARGET) $(SRCS)

clean:
>-del /Q $(TARGET)
