#ifndef BM_BM_SIM_INIT_PARSER_H_
#define BM_BM_SIM_INIT_PARSER_H_

#include <string>
#include <unordered_map>
#include <memory>
#include <vector>
#include <tuple>

#include "parser.h"
#include "phv.h"
#include "parser_error.h"

#ifdef JSONCPP_FOUND
#include "jsoncpp/json.h"
#endif

namespace bm {

class PHVFactory;
class HeaderType;
class ParseState;
class Parser;
class ParseVSet;
class ArithExpression;
class BoolExpression;
class ParserActionFn;

// Helper class to initialize parser from JSON, similar to P4Objects::init_parsers
class ParserInitHelper {
 public:
  ParserInitHelper(PHVFactory &phv_factory, const ErrorCodeMap &error_codes);

  // Initialize parser from JSON configuration
  // Returns 0 on success, non-zero on error
  int init_parser_from_json(const Json::Value &cfg_parser, Parser &parser);

  // Initialize header types (called before init_parser)
  void init_header_types_from_json(const Json::Value &cfg_root);

  // Initialize headers (called before init_parser)
  void init_headers_from_json(const Json::Value &cfg_root);

  // Transfer ownership of header_types_map_ to caller (to ensure HeaderType objects remain valid)
  std::unordered_map<std::string, std::unique_ptr<HeaderType>> take_header_types_map() {
    return std::move(header_types_map_);
  }

 private:
  // Helper functions (similar to P4Objects)
  header_id_t get_header_id_cfg(const std::string &name) const;
  void add_header_id(const std::string &name, header_id_t header_id);
  int get_field_offset(header_id_t header_id, const std::string &field_name) const;
  size_t get_field_bits(header_id_t header_id, int field_offset) const;
  std::tuple<header_id_t, int> field_info(const std::string &header_name,
                                          const std::string &field_name) const;

  // Helper for building expressions (simplified version)
  void build_expression(const Json::Value &cfg_expr, ArithExpression *expr);
  void build_expression(const Json::Value &cfg_expr, BoolExpression *expr);

  // Helper for adding primitives (simplified version)
  void add_primitive_to_action(const Json::Value &cfg_primitive,
                                ParserActionFn *action_fn);

  // Helper for parsing transitions
  void parse_transitions(const Json::Value &cfg_parse_states,
                         const std::unordered_map<std::string, ParseState*> &parse_states_map);

  PHVFactory &phv_factory_;
  const ErrorCodeMap &error_codes_;
  std::unordered_map<std::string, header_id_t> header_ids_map_{};
  std::unordered_map<std::string, HeaderType*> header_to_type_map_{};
  std::unordered_map<std::string, std::unique_ptr<HeaderType>> header_types_map_{};
  std::vector<std::unique_ptr<ParserActionFn>> parse_methods_{};
};

}  // namespace bm

#endif  // BM_BM_SIM_INIT_PARSER_H_

