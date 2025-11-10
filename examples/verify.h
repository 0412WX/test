#pragma once

#include <cstdint>
#include <string>

namespace bm { class Packet; }

namespace verify {

// Basic correctness check for Ethernet+IPv4(+UDP) style packets after parsing.
// Returns true if parsed headers are valid and key fields are consistent.
bool check_basic_ipv4_udp(const bm::Packet &packet, std::string *why_not = nullptr);

}


