// Minimal PCAP reader for offline files (little/big endian aware)
#pragma once

#include <cstdint>
#include <vector>
#include <string>

namespace pcap {

struct Record {
  std::vector<uint8_t> data;  // captured packet bytes
  uint32_t orig_len{0};       // original length on the wire
};

// Read all packets from a PCAP file; throws std::runtime_error on error.
std::vector<Record> read_pcap_file(const std::string &path);

} // namespace pcap


