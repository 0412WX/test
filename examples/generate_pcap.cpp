// Generate PCAP file with packets matching table entries
#include <iostream>
#include <fstream>
#include <vector>
#include <cstring>
#include <cstdint>
#include <iomanip>

// PCAP file format structures
struct PcapGlobalHeader {
  uint32_t magic_number;   // 0xa1b2c3d4
  uint16_t version_major;  // 2
  uint16_t version_minor;  // 4
  int32_t  thiszone;       // 0
  uint32_t sigfigs;        // 0
  uint32_t snaplen;        // 65535
  uint32_t network;        // 1 (Ethernet)
};

struct PcapRecordHeader {
  uint32_t ts_sec;         // timestamp seconds
  uint32_t ts_usec;        // timestamp microseconds
  uint32_t incl_len;       // included length
  uint32_t orig_len;       // original length
};

// Ethernet header (14 bytes)
struct EthernetHeader {
  uint8_t dst_mac[6];
  uint8_t src_mac[6];
  uint16_t ether_type;
};

// Create a simple Ethernet packet
std::vector<uint8_t> create_ethernet_packet(const uint8_t* dst_mac, 
                                            const uint8_t* src_mac,
                                            const std::vector<uint8_t>& payload = {}) {
  std::vector<uint8_t> packet;
  
  EthernetHeader eth;
  std::memcpy(eth.dst_mac, dst_mac, 6);
  std::memcpy(eth.src_mac, src_mac, 6);
  // ether_type in network byte order (big endian): 0x0800 for IPv4
  eth.ether_type = 0x0800; // Will be written as big-endian
  
  // Ensure minimum packet size (64 bytes including FCS, so 60 bytes without)
  size_t min_size = 60;
  size_t packet_size = sizeof(EthernetHeader) + payload.size();
  if (packet_size < min_size) {
    packet_size = min_size;
  }
  
  packet.resize(packet_size);
  // Write Ethernet header manually to ensure correct byte order
  std::memcpy(packet.data(), eth.dst_mac, 6);
  std::memcpy(packet.data() + 6, eth.src_mac, 6);
  // Write ether_type in big-endian (network byte order)
  packet[12] = (eth.ether_type >> 8) & 0xFF;
  packet[13] = eth.ether_type & 0xFF;
  if (!payload.empty()) {
    std::memcpy(packet.data() + sizeof(EthernetHeader), payload.data(), payload.size());
  }
  // Zero-pad the rest
  if (packet_size > sizeof(EthernetHeader) + payload.size()) {
    std::memset(packet.data() + sizeof(EthernetHeader) + payload.size(), 0, 
                packet_size - sizeof(EthernetHeader) - payload.size());
  }
  
  return packet;
}

void write_pcap_file(const std::string& filename, 
                     const std::vector<std::vector<uint8_t>>& packets) {
  std::ofstream out(filename, std::ios::binary);
  if (!out) {
    std::cerr << "Error: Cannot open file for writing: " << filename << std::endl;
    return;
  }
  
  // Write global header
  PcapGlobalHeader gh;
  gh.magic_number = 0xa1b2c3d4;
  gh.version_major = 2;
  gh.version_minor = 4;
  gh.thiszone = 0;
  gh.sigfigs = 0;
  gh.snaplen = 65535;
  gh.network = 1; // Ethernet
  out.write(reinterpret_cast<const char*>(&gh), sizeof(gh));
  
  // Write packets
  uint32_t timestamp = 1000000; // Start timestamp
  for (const auto& packet : packets) {
    PcapRecordHeader rh;
    rh.ts_sec = timestamp / 1000000;
    rh.ts_usec = timestamp % 1000000;
    rh.incl_len = packet.size();
    rh.orig_len = packet.size();
    
    out.write(reinterpret_cast<const char*>(&rh), sizeof(rh));
    out.write(reinterpret_cast<const char*>(packet.data()), packet.size());
    
    timestamp += 1000; // Increment by 1ms
  }
  
  std::cout << "Generated PCAP file: " << filename << " with " << packets.size() << " packets" << std::endl;
}

int main(int argc, char* argv[]) {
  if (argc < 2) {
    std::cerr << "Usage: " << argv[0] << " <output_pcap_file> [num_packets]" << std::endl;
    std::cerr << "Default: 1000 packets" << std::endl;
    return 1;
  }
  
  std::string output_file = argv[1];
  int num_packets = 1000;
  if (argc >= 3) {
    num_packets = std::stoi(argv[2]);
  }
  
  // MAC addresses from table entries
  uint8_t mac1[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x01}; // 00:00:00:00:00:01
  uint8_t mac2[6] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x02}; // 00:00:00:00:00:02
  uint8_t mac3[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff}; // ff:ff:ff:ff:ff:ff
  uint8_t mac4[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}; // aa:bb:cc:dd:ee:ff
  
  // Source MAC (arbitrary)
  uint8_t src_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
  
  // Simple payload (minimal IP/UDP packet for testing)
  // Minimum Ethernet frame is 60 bytes (without FCS), so we need at least 46 bytes payload
  std::vector<uint8_t> payload = {
    0x45, 0x00, 0x00, 0x28, // IP header: version, IHL, ToS, total length
    0x00, 0x01, 0x00, 0x00, // ID, flags, fragment offset
    0x40, 0x11, 0x00, 0x00, // TTL, protocol (UDP), checksum
    0xc0, 0xa8, 0x01, 0x01, // src IP: 192.168.1.1
    0xc0, 0xa8, 0x01, 0x02, // dst IP: 192.168.1.2
    0x30, 0x39, 0x00, 0x50, // UDP: src port 12345, dst port 80
    0x00, 0x14, 0x00, 0x00, // UDP: length, checksum
    0x00, 0x01, 0x02, 0x03, // UDP payload
    0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b,
    0x0c, 0x0d, 0x0e, 0x0f
  };
  
  std::vector<std::vector<uint8_t>> packets;
  
  // Generate packets with MAC addresses that match table entries
  // Distribute evenly among the 4 MAC addresses
  for (int i = 0; i < num_packets; i++) {
    const uint8_t* dst_mac;
    switch (i % 4) {
      case 0: dst_mac = mac1; break;
      case 1: dst_mac = mac2; break;
      case 2: dst_mac = mac3; break;
      case 3: dst_mac = mac4; break;
    }
    
    auto packet = create_ethernet_packet(dst_mac, src_mac, payload);
    packets.push_back(packet);
  }
  
  write_pcap_file(output_file, packets);
  
  std::cout << "\nPacket distribution:" << std::endl;
  std::cout << "  MAC 00:00:00:00:00:01: " << (num_packets / 4 + (num_packets % 4 > 0 ? 1 : 0)) << " packets" << std::endl;
  std::cout << "  MAC 00:00:00:00:00:02: " << (num_packets / 4 + (num_packets % 4 > 1 ? 1 : 0)) << " packets" << std::endl;
  std::cout << "  MAC ff:ff:ff:ff:ff:ff: " << (num_packets / 4 + (num_packets % 4 > 2 ? 1 : 0)) << " packets" << std::endl;
  std::cout << "  MAC aa:bb:cc:dd:ee:ff: " << (num_packets / 4) << " packets" << std::endl;
  
  return 0;
}

