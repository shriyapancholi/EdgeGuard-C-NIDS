# Use 'pcap-config' tool to get the necessary compiler and linker flags
PCAP_CFLAGS := $(shell pcap-config --cflags)
PCAP_LIBS := $(shell pcap-config --libs)

# Compiler
CXX = g++

# Target executable name
TARGET = edgeguard

# Source file
SRC = main.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) -o $(TARGET) $(SRC) $(PCAP_CFLAGS) $(PCAP_LIBS) -std=c++11 -Wall

clean:
	rm -f $(TARGET)