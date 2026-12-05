CXX := g++
CXXFLAGS := -std=c++20 -Wall -Wextra -Werror -O2 -I.. $(if $(strip $(shell pg_config --includedir 2>/dev/null)),-I$(shell pg_config --includedir 2>/dev/null))
LDLIBS := -lpq -lsqlite3

BUILD := build

.PHONY: all test clean

all: $(BUILD)/store_test.exe $(BUILD)/meter_test.exe $(BUILD)/pg_test.exe

$(BUILD):
ifeq ($(OS),Windows_NT)
	if not exist $(BUILD) mkdir $(BUILD)
else
	mkdir -p $(BUILD)
endif

$(BUILD)/db.o: db.cpp db.hpp ../jar/jar.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c db.cpp -o $(BUILD)/db.o

$(BUILD)/jar.o: ../jar/jar.cpp ../jar/jar.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c ../jar/jar.cpp -o $(BUILD)/jar.o

$(BUILD)/meter.o: ../meter/meter.cpp ../meter/meter.hpp db.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c ../meter/meter.cpp -o $(BUILD)/meter.o

$(BUILD)/store_test.o: ../../tests/store/db_test.cpp db.hpp ../jar/jar.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c ../../tests/store/db_test.cpp -o $(BUILD)/store_test.o

$(BUILD)/meter_test.o: ../../tests/meter/meter_test.cpp ../meter/meter.hpp db.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c ../../tests/meter/meter_test.cpp -o $(BUILD)/meter_test.o

$(BUILD)/pg_test.o: ../../tests/store/pg_test.cpp db.hpp ../jar/jar.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c ../../tests/store/pg_test.cpp -o $(BUILD)/pg_test.o

$(BUILD)/pg_test.exe: $(BUILD)/pg_test.o $(BUILD)/db.o $(BUILD)/jar.o
	$(CXX) $(CXXFLAGS) -o $(BUILD)/pg_test.exe $(BUILD)/pg_test.o $(BUILD)/db.o $(BUILD)/jar.o $(LDLIBS)

$(BUILD)/store_test.exe: $(BUILD)/store_test.o $(BUILD)/db.o $(BUILD)/jar.o
	$(CXX) $(CXXFLAGS) -o $(BUILD)/store_test.exe $(BUILD)/store_test.o $(BUILD)/db.o $(BUILD)/jar.o $(LDLIBS)

$(BUILD)/meter_test.exe: $(BUILD)/meter_test.o $(BUILD)/meter.o $(BUILD)/db.o
	$(CXX) $(CXXFLAGS) -o $(BUILD)/meter_test.exe $(BUILD)/meter_test.o $(BUILD)/meter.o $(BUILD)/db.o $(LDLIBS)

test: all
	$(BUILD)/store_test.exe
	$(BUILD)/meter_test.exe
	python3 ../../tests/store/pg_test.py $(BUILD)/pg_test.exe

clean:
ifeq ($(OS),Windows_NT)
	if exist $(BUILD) rmdir /S /Q $(BUILD)
else
	rm -rf $(BUILD)
endif
