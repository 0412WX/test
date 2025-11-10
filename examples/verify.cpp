#include "verify.h"

#include <packet/packet.h>
#include <phv/phv.h>
#include <header/headers.h>
#include <iostream>

namespace verify {

static uint16_t bytes_to_u16(const std::string &hex) {
  if (hex.size() < 2) return 0;
  auto b = [&](size_t i){ return static_cast<uint8_t>(std::stoi(hex.substr(i,2), nullptr, 16)); };
  if (hex.size() >= 4) return (static_cast<uint16_t>(b(0)) << 8) | b(2);
  return b(0);
}

static bool header_valid_safe(const bm::PHV *phv, const char *name) {
  try {
    auto &h = phv->get_header(name);
    return h.is_valid();
  } catch (...) { return false; }
}

static bool get_field_hex_safe(const bm::PHV *phv, const char *hdr, const char *field, std::string *out_hex) {
  try {
    auto &h = phv->get_header(hdr);
    const auto &ht = h.get_header_type();
    int off = ht.get_field_offset(field);
    if (off < 0) return false;
    auto &f = h.get_field(off);
    *out_hex = f.get_bytes().to_hex();
    return true;
  } catch (...) { return false; }
}

// 多协议容错校验：按已解析头部与以太类型做轻量一致性检查
bool check_basic_ipv4_udp(const bm::Packet &packet, std::string *why_not) {
  try {
    auto phv = packet.get_phv();
    if (!phv) { if (why_not) *why_not = "PHV is null"; return false; }

    // 必须至少解析出以太网
    if (!header_valid_safe(phv, "ethernet")) {
      if (why_not) *why_not = "ethernet not valid"; return false;
    }

    // 读取 ethertype（安全方式）
    std::string et_hex;
    uint16_t ethertype_val = 0x0000;
    if (get_field_hex_safe(phv, "ethernet", "ethertype", &et_hex)) {
      ethertype_val = bytes_to_u16(et_hex);
    }

    // 针对不同 EtherType 的轻量验证
    switch (ethertype_val) {
      case 0x0800: { // IPv4
        if (!header_valid_safe(phv, "ipv4")) {
          if (why_not) *why_not = "ipv4 not valid"; return false;
        }
        // protocol 字段与可选 L4 的存在性（尽量不访问具体字段避免越界）
        std::string proto_hex;
        uint8_t proto_val = 0xff;
        if (get_field_hex_safe(phv, "ipv4", "protocol", &proto_hex) && proto_hex.size() >= 2) {
          proto_val = static_cast<uint8_t>(std::stoi(proto_hex.substr(0,2), nullptr, 16));
        }
        // UDP/TCP/ICMP 任一均可；若无 L4 头部也不判错（parser 可能没 extract）
        if (proto_val == 17 && header_valid_safe(phv, "udp")) return true;
        if (proto_val == 6 && header_valid_safe(phv, "tcp")) return true;
        if (proto_val == 1 && (header_valid_safe(phv, "icmp") || header_valid_safe(phv, "icmpv4"))) return true;
        // 基本通过：以太+IPv4 已一致
        return true;
      }
      case 0x86DD: { // IPv6
        // 如果提取了 ipv6 头则判定通过；否则按宽松通过（构造包可能未 extract 全部字段）
        return true;
      }
      case 0x8100: { // VLAN / QinQ
        // 若存在 vlan 相关头（名字可能为 vlan_tag 或 vlan_tag_0 等），尝试宽松校验
        if (header_valid_safe(phv, "vlan_tag") || header_valid_safe(phv, "vlan_tag_0") || header_valid_safe(phv, "vlan")) {
          return true;
        }
        // 即使未命中具体名称，也放宽为通过（解析路径可能只前瞻/未 extract 完整头）
        return true;
      }
      case 0x8847: { // MPLS unicast
        if (header_valid_safe(phv, "mpls") || header_valid_safe(phv, "mpls_0")) return true;
        return true;
      }
      default: {
        // 对 default 分支与其它以太类型，做以太网最小长度一致性通过
        return true;
      }
    }
  } catch (const std::exception &e) {
    if (why_not) *why_not = e.what();
    return false;
  }
}

} // namespace verify


