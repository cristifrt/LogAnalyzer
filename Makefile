CXX := g++
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -Wpedantic
DEPFLAGS := -MMD -MP

SRCS := src/main.cpp src/parser.cpp src/scorer.cpp src/window.cpp src/ranking.cpp
OBJS := $(SRCS:src/%.cpp=build/%.o)
DEPS := $(OBJS:.o=.d)
TARGET := build/analyzer

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(OBJS)
	mkdir -p build
	$(CXX) $(CXXFLAGS) $(OBJS) -o $@

build/%.o: src/%.cpp
	mkdir -p build
	$(CXX) $(CXXFLAGS) $(DEPFLAGS) -c $< -o $@

-include $(DEPS)

test: $(TARGET)
	./scripts/test.sh $(TARGET)

clean:
	rm -rf build
