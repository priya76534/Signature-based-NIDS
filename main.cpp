#define _WINSOCK_DEPRECATED_NO_WARNINGS
#define _WIN32_WINNT 0x0601

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#include <pcap.h>

#include <iostream>
#include <vector>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <queue>
#include <chrono>
#include <iomanip>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wpcap.lib")

// ============================================================================
// 1. PACKED NETWORK PROTOCOL HEADERS (1-Byte Alignment)
// ============================================================================
#pragma pack(push, 1)

struct EthernetHeader {
    uint8_t  dest_mac[6];
    uint8_t  src_mac[6];
    uint16_t ethertype;      // 0x0800 = IPv4
};

struct IPv4Header {
    uint8_t  ihl_version;    // Version (4 bits) + Header Length (4 bits)
    uint8_t  tos;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t  ttl;
    uint8_t  protocol;       // 1 = ICMP, 6 = TCP, 17 = UDP
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dest_ip;
};

struct TCPHeader {
    uint16_t src_port;
    uint16_t dest_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset;
    uint8_t  flags;          // FIN=0x01, SYN=0x02, RST=0x04, PSH=0x08, ACK=0x10
    uint16_t window_size;
    uint16_t checksum;
    uint16_t urgent_ptr;
};

#pragma pack(pop)

// ============================================================================
// 2. THREAD-SAFE PACKET QUEUE (Windows Native Synchronization)
// ============================================================================
struct PacketInfo {
    std::string src_ip;
    std::string dest_ip;
    uint8_t     protocol;
    uint16_t    src_port;
    uint16_t    dest_port;
    uint8_t     tcp_flags;
    std::chrono::steady_clock::time_point timestamp;
};

std::queue<PacketInfo> packet_queue;
CRITICAL_SECTION queue_cs;
volatile bool is_running = true;

// ============================================================================
// 3. INTRUSION DETECTION ENGINE
// ============================================================================
struct ScanTracker {
    std::unordered_set<uint16_t> target_ports;
    std::chrono::steady_clock::time_point window_start;
    bool alerted = false;
};

struct FloodTracker {
    int packet_count = 0;
    std::chrono::steady_clock::time_point window_start;
    bool alerted = false;
};

const int PORT_SCAN_THRESHOLD = 5;   // > 5 distinct ports
const int TIME_WINDOW_SEC     = 3;   // within 3 seconds
const int ICMP_FLOOD_LIMIT    = 20;  // > 20 ICMP packets in 3 seconds

std::string ipToString(uint32_t ip_net_order) {
    struct in_addr addr;
    addr.s_addr = ip_net_order;
    return std::string(inet_ntoa(addr));
}

void logAlert(const std::string& severity, const std::string& attack_type,
              const std::string& src_ip, const std::string& dest_ip,
              const std::string& details) {
    std::cout << "\n==============================================================\n";
    std::cout << "[ALERT - " << severity << "] " << attack_type << "\n";
    std::cout << "Source IP  : " << src_ip << "  -->  Target IP: " << dest_ip << "\n";
    std::cout << "Details    : " << details << "\n";
    std::cout << "==============================================================\n\n";
}

unsigned __stdcall detectionWorker(void* arg) {
    std::unordered_map<std::string, ScanTracker> port_scan_map;
    std::unordered_map<std::string, FloodTracker> icmp_flood_map;

    while (is_running) {
        bool has_packet = false;
        PacketInfo pkt;

        EnterCriticalSection(&queue_cs);
        if (!packet_queue.empty()) {
            pkt = packet_queue.front();
            packet_queue.pop();
            has_packet = true;
        }
        LeaveCriticalSection(&queue_cs);

        if (!has_packet) {
            Sleep(5); // Yield CPU briefly when queue is empty
            continue;
        }

        // --- RULE 1: TCP PORT SCAN DETECTION ---
        if (pkt.protocol == IPPROTO_TCP) {
            bool is_syn_only = (pkt.tcp_flags & 0x02) && !(pkt.tcp_flags & 0x10);
            if (is_syn_only) {
                auto& tracker = port_scan_map[pkt.src_ip];

                if (tracker.target_ports.empty()) {
                    tracker.window_start = pkt.timestamp;
                }

                auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                    pkt.timestamp - tracker.window_start).count();

                if (elapsed > TIME_WINDOW_SEC) {
                    tracker.target_ports.clear();
                    tracker.window_start = pkt.timestamp;
                    tracker.alerted = false;
                }

                tracker.target_ports.insert(pkt.dest_port);

                if (tracker.target_ports.size() >= PORT_SCAN_THRESHOLD && !tracker.alerted) {
                    tracker.alerted = true;
                    logAlert("HIGH", "TCP Port Scan Detected", pkt.src_ip, pkt.dest_ip,
                             "Scanned " + std::to_string(tracker.target_ports.size()) +
                             " distinct ports within " + std::to_string(TIME_WINDOW_SEC) + "s.");
                }
            }
        }

        // --- RULE 2: ICMP PING FLOOD DETECTION ---
        if (pkt.protocol == IPPROTO_ICMP) {
            auto& tracker = icmp_flood_map[pkt.src_ip];

            if (tracker.packet_count == 0) {
                tracker.window_start = pkt.timestamp;
            }

            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                pkt.timestamp - tracker.window_start).count();

            if (elapsed > TIME_WINDOW_SEC) {
                tracker.packet_count = 0;
                tracker.window_start = pkt.timestamp;
                tracker.alerted = false;
            }

            tracker.packet_count++;

            if (tracker.packet_count >= ICMP_FLOOD_LIMIT && !tracker.alerted) {
                tracker.alerted = true;
                logAlert("MEDIUM", "ICMP Ping Flood Detected", pkt.src_ip, pkt.dest_ip,
                         "Received " + std::to_string(tracker.packet_count) +
                         " ICMP packets within " + std::to_string(TIME_WINDOW_SEC) + "s.");
            }
        }
    }
    return 0;
}

// ============================================================================
// 4. NPCAP PACKET CAPTURE THREAD
// ============================================================================
unsigned __stdcall captureWorker(void* arg) {
    pcap_t* handle = static_cast<pcap_t*>(arg);
    struct pcap_pkthdr* header;
    const u_char* pkt_data;
    int res;

    while (is_running && (res = pcap_next_ex(handle, &header, &pkt_data)) >= 0) {
        if (res == 0) continue;

        if (header->caplen < sizeof(EthernetHeader)) continue;
        const auto* eth = reinterpret_cast<const EthernetHeader*>(pkt_data);

        if (ntohs(eth->ethertype) != 0x0800) continue;

        if (header->caplen < sizeof(EthernetHeader) + sizeof(IPv4Header)) continue;
        const auto* ip = reinterpret_cast<const IPv4Header*>(pkt_data + sizeof(EthernetHeader));

        uint8_t ip_header_len = (ip->ihl_version & 0x0F) * 4;
        if (ip_header_len < 20) continue;

        PacketInfo info;
        info.src_ip    = ipToString(ip->src_ip);
        info.dest_ip   = ipToString(ip->dest_ip);
        info.protocol  = ip->protocol;
        info.src_port  = 0;
        info.dest_port = 0;
        info.tcp_flags = 0;
        info.timestamp = std::chrono::steady_clock::now();

        if (ip->protocol == IPPROTO_TCP) {
            size_t tcp_offset = sizeof(EthernetHeader) + ip_header_len;
            if (header->caplen >= tcp_offset + sizeof(TCPHeader)) {
                const auto* tcp = reinterpret_cast<const TCPHeader*>(pkt_data + tcp_offset);
                info.src_port  = ntohs(tcp->src_port);
                info.dest_port = ntohs(tcp->dest_port);
                info.tcp_flags = tcp->flags;
            }
        }

        std::cout << "[PKT] " << std::setw(15) << info.src_ip
                  << " -> " << std::setw(15) << info.dest_ip
                  << " | Proto: " << (int)info.protocol
                  << " | DstPort: " << info.dest_port << "\n";

        EnterCriticalSection(&queue_cs);
        packet_queue.push(info);
        LeaveCriticalSection(&queue_cs);
    }
    return 0;
}

// ============================================================================
// 5. MAIN ENTRY POINT
// ============================================================================
int main() {
    InitializeCriticalSection(&queue_cs);

    WSADATA wsaData;
    if (WSAStartup(MAKEWORD(2, 2), &wsaData) != 0) {
        std::cerr << "WSAStartup failed.\n";
        return 1;
    }

    pcap_if_t* alldevs;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        std::cerr << "Error finding network devices: " << errbuf << "\n";
        WSACleanup();
        return 1;
    }

    std::vector<pcap_if_t*> devices;
    int i = 0;
    std::cout << "=== Available Network Interfaces ===\n";
    for (pcap_if_t* d = alldevs; d != nullptr; d = d->next) {
        devices.push_back(d);
        std::cout << ++i << ". " << (d->description ? d->description : d->name) << "\n";
    }

    if (devices.empty()) {
        std::cerr << "No interfaces found. Ensure Npcap is installed.\n";
        WSACleanup();
        return 1;
    }

    int choice = 0;
    std::cout << "\nSelect interface number to monitor (1-" << devices.size() << "): ";
    std::cin >> choice;
    if (choice < 1 || choice > static_cast<int>(devices.size())) {
        std::cerr << "Invalid selection.\n";
        pcap_freealldevs(alldevs);
        WSACleanup();
        return 1;
    }

    pcap_if_t* selected_dev = devices[choice - 1];

    pcap_t* handle = pcap_open_live(selected_dev->name, 65536, 1, 100, errbuf);

   if (handle == nullptr) {
std::cerr << "Unable to open adapter: " << errbuf << "\n";
pcap_freealldevs(alldevs);
WSACleanup();
return 1;
}
std::cout << "\n[] Monitoring started on: "
<< (selected_dev->description ? selected_dev->description : selected_dev->name)
<< "\n[] Press ENTER to stop...\n\n";
pcap_freealldevs(alldevs);
HANDLE hDetector = (HANDLE)_beginthreadex(nullptr, 0, detectionWorker, nullptr, 0, nullptr);
HANDLE hSniffer  = (HANDLE)_beginthreadex(nullptr, 0, captureWorker, handle, 0, nullptr);
std::cin.ignore();
std::cin.get();
is_running = false;
pcap_breakloop(handle);
WaitForSingleObject(hSniffer, INFINITE);
WaitForSingleObject(hDetector, INFINITE);
CloseHandle(hSniffer);
CloseHandle(hDetector);
DeleteCriticalSection(&queue_cs);
pcap_close(handle);
WSACleanup();
std::cout << "[*] NIDS stopped cleanly.\n";
return 0;
}