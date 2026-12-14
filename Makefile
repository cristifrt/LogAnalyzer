CXX := g++
CXXFLAGS := -std=c++20 -O2 -Wall -Wextra -Wpedantic

build/analyzer: src/analyzer.cpp
	mkdir -p build
	$(CXX) $(CXXFLAGS) $< -o $@
