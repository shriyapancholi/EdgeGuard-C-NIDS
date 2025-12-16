🛡️ EdgeGuard: Real-Time C++ Network Intrusion Detection System (NIDS)
EdgeGuard is a high-performance, low-level network security monitoring tool built in C++ to analyze raw network traffic and detect common adversarial reconnaissance techniques, such as SYN Port Scanning, in real-time.

The project demonstrates mastery of low-level systems programming, network protocol parsing, and high-performance data structure utilization.

⚙️ Technical Stack
Core Language: C++14/17 (Focus on performance and memory management).

Networking Library: libpcap (The industry standard for raw packet capture).

Data Structures: C++ STL (std::map, std::set) for building stateful, high-speed detection logic.

Tooling: make (for compilation), sudo (required for raw packet access), nmap (used for attack simulation).

✨ Key Features
Raw Packet Parsing (L2/L3/L4):

Performs direct, byte-level analysis of captured network frames.

Explicitly parses Ethernet, IPv4, and TCP headers using C-style structs and pointer arithmetic.

Handles network byte order conversion (ntohs, inet_ntoa) to ensure correct interpretation of multi-byte fields regardless of host architecture.

Stateful Port Scan Detection:

Maintains the state of potential attackers using a high-performance data structure (std::map<Source IP, std::set<Destination Ports>>).

Triggers an 🚨 ALERT if a single source IP initiates a connection (sends a SYN flag) to 3 or more unique destination ports within the monitoring window.

Analyzes raw TCP flag combinations (Flags: 0x02 for pure SYN probes) to specifically target stealthy scans.