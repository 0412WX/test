#include <parser/parser.h>
#include <packet/packet.h>
#include <packet/packet_buffer.h>
#include <phv/phv.h>
#include <phv/phv_source.h>
#include <error/parser_error.h>
#include <header/headers.h>

#include <iostream>
#include <vector>
#include <string>
#include <memory>

#include "pcap_reader.h"
#include "verify.h"

static void usage(const char *prog) {
  std::cout << "Usage: " << prog << " <pcap_file> [json_file=examples/simple_parser.json]" << std::endl;
}

int main(int argc, char **argv) {
  if (argc < 2) { usage(argv[0]); return 2; }
  const std::string pcap_path = argv[1];
  const std::string json_path = (argc >= 3) ? argv[2] : "examples/simple_parser.json";

  try {
    // Load packets from PCAP
    auto records = pcap::read_pcap_file(pcap_path);
    if (records.empty()) {
      std::cerr << "No packets found in pcap: " << pcap_path << std::endl; return 1;
    }

    // Prepare parser
    auto error_codes = bm::ErrorCodeMap::make_with_core();
    bm::PHVFactory phv_factory;
    bm::Parser parser("parser", 0, &error_codes);
    int init_result = parser.init_from_json_file(json_path, phv_factory, "parser");
    if (init_result != 0) {
      std::cerr << "Failed to init parser from JSON: " << json_path << std::endl; return 1;
    }
    auto phv_source = bm::PHVSourceIface::make_phv_source();
    phv_source->set_phv_factory(0, &phv_factory);

    // Iterate packets
    size_t num_ok = 0, num_fail = 0;
    for (size_t i = 0; i < records.size(); ++i) {
      const auto &rec = records[i];
      const size_t buf_size = rec.data.size() * 2 + 64;
      bm::PacketBuffer buffer(buf_size, reinterpret_cast<const char*>(rec.data.data()), rec.data.size());
      bm::Packet pkt = bm::Packet::make_new(0, /*cxt_id*/ 1, /*ingress_port*/ i+1, /*packet_id*/ 0,
                                            rec.data.size(), std::move(buffer), phv_source.get());

      parser.parse(&pkt);

      std::string reason;
      if (verify::check_basic_ipv4_udp(pkt, &reason)) {
        ++num_ok;
      } else {
        ++num_fail;
        std::cerr << "Packet #" << i << " verification failed: " << reason << std::endl;
      }
    }

    std::cout << "Summary: OK=" << num_ok << ", FAIL=" << num_fail << ", TOTAL=" << records.size() << std::endl;
    return (num_fail == 0) ? 0 : 1;
  } catch (const std::exception &e) {
    std::cerr << "Error: " << e.what() << std::endl;
    return 1;
  }
}


