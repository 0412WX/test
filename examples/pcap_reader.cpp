#include "pcap_reader.h"

#include <cstdio>
#include <stdexcept>
#include <cstring>

namespace pcap {

namespace {
struct GlobalHeader {
  uint32_t magic_number;   // 0xa1b2c3d4 or byte-swapped 0xd4c3b2a1
  uint16_t version_major;
  uint16_t version_minor;
  int32_t thiszone;
  uint32_t sigfigs;
  uint32_t snaplen;
  uint32_t network;
};

struct RecordHeader {
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t incl_len;
  uint32_t orig_len;
};

static inline uint16_t bswap16(uint16_t v) { return (v >> 8) | (v << 8); }
static inline uint32_t bswap32(uint32_t v) {
  return ((v & 0x000000FFu) << 24) |
         ((v & 0x0000FF00u) << 8)  |
         ((v & 0x00FF0000u) >> 8)  |
         ((v & 0xFF000000u) >> 24);
}
} // namespace

std::vector<Record> read_pcap_file(const std::string &path) {
  std::vector<Record> records;
  FILE *f = std::fopen(path.c_str(), "rb");
  if (!f) throw std::runtime_error("Failed to open PCAP file: " + path);

  GlobalHeader gh{};
  if (std::fread(&gh, sizeof(gh), 1, f) != 1) {
    std::fclose(f);
    throw std::runtime_error("Failed to read PCAP global header");
  }

  bool swapped = false;
  if (gh.magic_number == 0xd4c3b2a1u) {
    swapped = true;
  } else if (gh.magic_number != 0xa1b2c3d4u) {
    std::fclose(f);
    throw std::runtime_error("Unsupported PCAP magic number");
  }

  auto rd32 = [&](uint32_t v){ return swapped ? bswap32(v) : v; };
  auto rd16 = [&](uint16_t v){ return swapped ? bswap16(v) : v; };
  (void)rd16; // silence unused warning

  const uint32_t snaplen = rd32(gh.snaplen);

  while (true) {
    RecordHeader rh{};
    if (std::fread(&rh, sizeof(rh), 1, f) != 1) break; // EOF
    uint32_t incl = rd32(rh.incl_len);
    uint32_t orig = rd32(rh.orig_len);
    if (incl > snaplen || incl > 10 * 1024 * 1024) {
      std::fclose(f);
      throw std::runtime_error("Invalid incl_len in PCAP record");
    }
    Record rec;
    rec.orig_len = orig;
    rec.data.resize(incl);
    if (incl > 0) {
      if (std::fread(rec.data.data(), 1, incl, f) != incl) {
        std::fclose(f);
        throw std::runtime_error("Failed to read PCAP record payload");
      }
    }
    records.push_back(std::move(rec));
  }

  std::fclose(f);
  return records;
}

} // namespace pcap


