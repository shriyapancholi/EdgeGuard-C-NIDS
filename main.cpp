#include <iostream>
#include <pcap.h>
#include <arpa/inet.h> 
#include <map>
#include <set>
#include <string>

// --- GLOBAL STATE FOR SCAN DETECTION ---
// Map to track [Source IP] -> Set of [Unique Ports attempted]
std::map<std::string, std::set<u_short>> port_scan_tracker;
const int PORT_SCAN_THRESHOLD = 3; // Alert if 5 unique ports are hit

// --- NETWORK STRUCTURES (No Change) ---
struct ethernet_header {
    u_char ether_dhost[6]; 
    u_char ether_shost[6]; 
    u_short ether_type;    
};
struct ip_header {
    u_char ip_vhl;      
    u_char ip_tos;       
    u_short ip_len;     
    u_short ip_id;       
    u_short ip_off;      
    u_char ip_ttl;       
    u_char ip_p;        
    u_short ip_sum;      
    struct in_addr ip_src, ip_dst; 
};
#define IP_HL(ip)       (((ip)->ip_vhl) & 0x0f) 
#define IP_V(ip)        (((ip)->ip_vhl) >> 4)   

struct tcp_header {
    u_short th_sport;    
    u_short th_dport;    
    uint32_t th_seq;     
    uint32_t th_ack;     
    u_char th_offx2;     
    u_char th_flags;     // This is the byte containing the flags (SYN, ACK, FIN, etc.)
    u_short th_win;      
    u_short th_sum;      
    u_short th_urp;      
};
#define TH_OFF(th)      (((th)->th_offx2 & 0xf0) >> 4) 

// --- TCP FLAG DEFINITIONS for Stealth Scans ---
#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PUSH 0x08
#define TH_ACK 0x10
#define TH_URG 0x20

// --- PACKET HANDLER FUNCTION ---

void packet_handler(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    const struct ethernet_header *ethernet;
    const struct ip_header *ip;
    const struct tcp_header *tcp;
    
    int size_ip;
    
    // 1. Get Ethernet Header
    ethernet = (struct ethernet_header*)(packet);
    
    // 2. Get IP Header (Offset: 14 bytes)
    ip = (struct ip_header*)(packet + 14);
    size_ip = IP_HL(ip)*4; 
    if (size_ip < 20) {
        return; 
    }
    
    std::string src_ip_str = inet_ntoa(ip->ip_src);
    std::string dst_ip_str = inet_ntoa(ip->ip_dst);

    // --- BASE PRINT SUMMARY ---
    std::cout << "\n--- EdgeGuard Analysis ---" << std::endl;
    std::cout << "Source IP: " << src_ip_str << ", Dest. IP: " << dst_ip_str << std::endl;
    
    
    // --- SECURITY RULE PROCESSING ---
    
    // 1. TCP Analysis (Ports and Flags)
    if (ip->ip_p == IPPROTO_TCP) {
        tcp = (struct tcp_header*)(packet + 14 + size_ip);
        u_short dst_port = ntohs(tcp->th_dport);
        u_char flags = tcp->th_flags;

        std::cout << "Protocol: TCP (Port " << dst_port << ", Flags: 0x" << std::hex << (int)flags << std::dec << ")" << std::endl;

        // RULE A: Stealth Scan Detection (Null Scan, Xmas Scan)
        // Null Scan: All flags are OFF (flags == 0)
        if (flags == 0) {
            std::cout << "🔥 INTRUSION ALERT: Null Scan Attempt from " << src_ip_str << std::endl;
        }
        // Xmas Scan: FIN, URG, PUSH flags are ON (all lit up like a Christmas tree)
        if ((flags & (TH_FIN | TH_URG | TH_PUSH)) == (TH_FIN | TH_URG | TH_PUSH)) {
            std::cout << "🔥 INTRUSION ALERT: Xmas Scan Attempt from " << src_ip_str << std::endl;
        }
        
        // RULE B: Port Scan Detection (Tracking unique destination ports)
        // Only track connections *to* non-local IPs that are not standard HTTP/S
        if (dst_port != 80 && dst_port != 443) {
            port_scan_tracker[src_ip_str].insert(dst_port);
            if (port_scan_tracker[src_ip_str].size() > PORT_SCAN_THRESHOLD) {
                std::cout << "🚨 ALERT: PORT SCAN DETECTED from " << src_ip_str 
                          << " (Attempted " << port_scan_tracker[src_ip_str].size() << " unique ports)" << std::endl;
            }
        }
        
        // RULE C: Insecure Protocol Alert (Telnet)
        if (dst_port == 23) {
             std::cout << "🚨 ALERT: Telnet Traffic Detected (Insecure Protocol)" << std::endl;
        }
    } 
    
    // 2. UDP/ICMP Analysis
    else if (ip->ip_p == IPPROTO_UDP) {
        std::cout << "Protocol: UDP" << std::endl;
    } else if (ip->ip_p == IPPROTO_ICMP) {
        std::cout << "Protocol: ICMP" << std::endl;
    } else {
        std::cout << "Protocol: Other (" << (int)ip->ip_p << ")" << std::endl;
    }
}

// --- MAIN FUNCTION (Uses en0) ---
int main(int argc, char *argv[]) {
    char *dev = (char*)"en0"; 
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle;

    // 1. Open the device for capturing
    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        std::cerr << "Error opening device " << dev << ": " << errbuf << std::endl;
        return 1;
    }

    std::cout << "EdgeGuard NIDS Initialized. Analyzing device: " << dev << std::endl;
    std::cout << "Starting detailed intrusion analysis (running indefinitely)..." << std::endl;
    std::cout << "Port Scan Threshold: " << PORT_SCAN_THRESHOLD << " unique ports." << std::endl;
    
    // Capture 50 packets
    pcap_loop(handle, -1, packet_handler, NULL);

    // 3. Cleanup
    pcap_close(handle);

    std::cout << "Analysis finished. EdgeGuard Shutting Down." << std::endl;
    return 0;
}