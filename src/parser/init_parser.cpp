#include <init_parser.h>
#include <parser.h>
#include <phv.h>
#include <headers.h>
#include <expressions.h>
#include <parser_act.h>
#include <logger.h>
#include <parser_error.h>

#include <fstream>
#include <stdexcept>

#ifdef JSONCPP_FOUND
#include "jsoncpp/json.h"
#endif

namespace bm {

namespace {

// Helper template functions (similar to P4Objects)
template <typename T>
void add_new_object(std::unordered_map<std::string, T> *map,
                    const std::string &type_name,
                    const std::string &name, T obj) {
  auto it = map->find(name);
  if (it != map->end()) {
    throw std::runtime_error(
        "Duplicate objects of type '" + type_name + "' with name '" + name + "'");
  }
  map->emplace(name, std::move(obj));
}

template <typename T>
const T &get_object(const std::unordered_map<std::string, T> &map,
                    const std::string &type_name,
                    const std::string &name) {
  auto it = map.find(name);
  if (it == map.end()) {
    throw std::runtime_error(
        "Invalid reference to object of type '" + type_name + "' with name '" + name + "'");
  }
  return it->second;
}

}  // namespace

ParserInitHelper::ParserInitHelper(PHVFactory &phv_factory, const ErrorCodeMap &error_codes)
    : phv_factory_(phv_factory), error_codes_(error_codes) {}

void ParserInitHelper::init_header_types_from_json(const Json::Value &cfg_root) {
#ifdef JSONCPP_FOUND
  if (!cfg_root.isMember("header_types") || !cfg_root["header_types"].isArray()) {
    return;
  }

  const Json::Value &cfg_header_types = cfg_root["header_types"];
  for (const auto &cfg_header_type : cfg_header_types) {
    if (!cfg_header_type.isMember("name") || !cfg_header_type.isMember("id")) continue;
    
    const std::string header_type_name = cfg_header_type["name"].asString();
    p4object_id_t header_type_id = cfg_header_type["id"].asInt();
    
    auto header_type = std::make_unique<HeaderType>(header_type_name, header_type_id);
    
    // Parse fields
    if (cfg_header_type.isMember("fields") && cfg_header_type["fields"].isArray()) {
      const Json::Value &cfg_fields = cfg_header_type["fields"];
      for (const auto &cfg_field : cfg_fields) {
        if (cfg_field.isArray() && cfg_field.size() >= 2) {
          const std::string field_name = cfg_field[0].asString();
          int field_width = cfg_field[1].asInt();
          bool is_signed = (cfg_field.size() > 2) ? cfg_field[2].asBool() : false;
          bool is_saturating = (cfg_field.size() > 3) ? cfg_field[3].asBool() : false;
          
          if (cfg_field[1].asString() == "*") {  // VL field
            Logger::get()->warn("VL fields not fully supported in simplified parser init");
          } else {
            if (field_width <= 0) {
              Logger::get()->error("Invalid field width {} for field '{}' in header type '{}'", 
                                  field_width, field_name, header_type_name);
              continue;
            }
            if (is_signed && field_width <= 1) {
              Logger::get()->warn("Signed field '{}' in header type '{}' has width {} <= 1, setting to unsigned", 
                                 field_name, header_type_name, field_width);
              is_signed = false;
            }
            header_type->push_back_field(field_name, field_width, is_signed, is_saturating);
          }
        }
      }
    }
    
    // CRITICAL FIX: Move header_type to map FIRST, then get the pointer from the map
    // This ensures the pointer remains valid after the move
    header_types_map_[header_type_name] = std::move(header_type);
    HeaderType *header_type_ptr = header_types_map_[header_type_name].get();
    header_to_type_map_[header_type_name] = header_type_ptr;
  }
#endif
}

void ParserInitHelper::init_headers_from_json(const Json::Value &cfg_root) {
#ifdef JSONCPP_FOUND
  if (!cfg_root.isMember("headers") || !cfg_root["headers"].isArray()) {
    return;
  }

  const Json::Value &cfg_headers = cfg_root["headers"];
  for (const auto &cfg_header : cfg_headers) {
    if (!cfg_header.isMember("name") || !cfg_header.isMember("id") || 
        !cfg_header.isMember("header_type")) continue;
    
    const std::string header_name = cfg_header["name"].asString();
    header_id_t header_id = cfg_header["id"].asInt();
    const std::string header_type_name = cfg_header["header_type"].asString();
    bool is_metadata = cfg_header.isMember("metadata") && cfg_header["metadata"].asBool();
    
    auto it = header_to_type_map_.find(header_type_name);
    if (it == header_to_type_map_.end()) {
      Logger::get()->error("Header type '{}' not found for header '{}'", 
                          header_type_name, header_name);
      continue;
    }
    
    HeaderType *header_type = it->second;
    header_to_type_map_[header_name] = header_type;
    
    // Add to PHVFactory
    phv_factory_.push_back_header(header_name, header_id, *header_type, is_metadata);
    phv_factory_.disable_all_field_arith(header_id);
    add_header_id(header_name, header_id);
    Logger::get()->debug("Added header '{}' (id: {}) to PHVFactory", header_name, header_id);
  }
  
  Logger::get()->info("Total headers added to PHVFactory: {}", header_ids_map_.size());
#else
  Logger::get()->error("JSONCPP not available");
#endif
}

int ParserInitHelper::init_parser_from_json(const Json::Value &cfg_parser, Parser &parser) {
#ifdef JSONCPP_FOUND
  try {
    std::unordered_map<std::string, ParseState*> current_parse_states;
    
    // First pass: create all parse states
    if (!cfg_parser.isMember("parse_states") || !cfg_parser["parse_states"].isArray()) {
      Logger::get()->error("Parse states must be an array");
      return 1;
    }
    
    const Json::Value &cfg_parse_states = cfg_parser["parse_states"];
    std::vector<std::unique_ptr<ParseState>> parse_states;  // Keep ownership
    
    for (const auto &cfg_parse_state : cfg_parse_states) {
      if (!cfg_parse_state.isMember("name") || !cfg_parse_state.isMember("id")) {
        Logger::get()->error("Parse state missing 'name' or 'id'");
        continue;
      }
      
      const std::string parse_state_name = cfg_parse_state["name"].asString();
      p4object_id_t state_id = cfg_parse_state["id"].asInt();
      
      auto parse_state = std::make_unique<ParseState>(parse_state_name, state_id);
      ParseState *parse_state_ptr = parse_state.get();
      
      // Process parser operations
      if (cfg_parse_state.isMember("parser_ops")) {
        const Json::Value &cfg_parser_ops = cfg_parse_state["parser_ops"];
        for (const auto &cfg_parser_op : cfg_parser_ops) {
          if (!cfg_parser_op.isMember("op")) continue;
          const std::string op_type = cfg_parser_op["op"].asString();
          const Json::Value &cfg_parameters = cfg_parser_op["parameters"];
          
          if (op_type == "extract") {
            if (cfg_parameters.size() < 1) {
              Logger::get()->error("Extract operation missing parameters");
              continue;
            }
            const Json::Value &cfg_extract = cfg_parameters[0];
            const std::string extract_type = cfg_extract["type"].asString();
            
            if (extract_type == "regular") {
              const std::string extract_header = cfg_extract["value"].asString();
              try {
                header_id_t header_id = get_header_id_cfg(extract_header);
                Logger::get()->debug("Adding extract for header '{}' (id: {})", extract_header, header_id);
                parse_state_ptr->add_extract(header_id);
              } catch (const std::exception &e) {
                Logger::get()->error("Failed to get header_id for '{}': {}", extract_header, e.what());
                return 1;
              }
            } else {
              Logger::get()->warn("Extract type '{}' not supported in simplified parser", extract_type);
            }
          } else if (op_type == "set") {
            // TODO: Implement set operations if needed
            Logger::get()->warn("Set operations not fully supported in simplified parser");
          } else if (op_type == "verify") {
            // TODO: Implement verify operations if needed
            Logger::get()->warn("Verify operations not fully supported in simplified parser");
          } else if (op_type == "primitive") {
            // TODO: Implement primitive operations if needed
            Logger::get()->warn("Primitive operations not fully supported in simplified parser");
          } else if (op_type == "shift") {
            if (cfg_parameters.size() >= 1) {
              auto shift_bytes = static_cast<size_t>(cfg_parameters[0].asInt());
              parse_state_ptr->add_shift(shift_bytes);
            }
          } else if (op_type == "advance") {
            // TODO: Implement advance operations if needed
            Logger::get()->warn("Advance operations not fully supported in simplified parser");
          }
        }
      }
      
      // Build transition key
      ParseSwitchKeyBuilder key_builder;
      if (cfg_parse_state.isMember("transition_key")) {
        const Json::Value &cfg_transition_key = cfg_parse_state["transition_key"];
        for (const auto &cfg_key_elem : cfg_transition_key) {
          const std::string type = cfg_key_elem["type"].asString();
          const Json::Value &cfg_value = cfg_key_elem["value"];
          
          if (type == "field") {
            if (cfg_value.isArray() && cfg_value.size() >= 2) {
              const auto field = field_info(cfg_value[0].asString(),
                                           cfg_value[1].asString());
              header_id_t header_id = std::get<0>(field);
              int field_offset = std::get<1>(field);
              key_builder.push_back_field(header_id, field_offset,
                                         get_field_bits(header_id, field_offset));
            }
          } else if (type == "lookahead") {
            if (cfg_value.isArray() && cfg_value.size() >= 2) {
              int offset = cfg_value[0].asInt();
              int bitwidth = cfg_value[1].asInt();
              key_builder.push_back_lookahead(offset, bitwidth);
            }
          }
        }
        
        if (cfg_parse_state["transition_key"].size() > 0u) {
          parse_state_ptr->set_key_builder(key_builder);
        }
      }
      
      current_parse_states[parse_state_name] = parse_state_ptr;
      parse_states.push_back(std::move(parse_state));
    }
    
    // Second pass: configure transitions
    for (const auto &cfg_parse_state : cfg_parse_states) {
      const std::string parse_state_name = cfg_parse_state["name"].asString();
      if (current_parse_states.count(parse_state_name) == 0) continue;
      ParseState *parse_state = current_parse_states[parse_state_name];
      
      if (cfg_parse_state.isMember("transitions")) {
        const Json::Value &cfg_transitions = cfg_parse_state["transitions"];
        for (const auto &cfg_transition : cfg_transitions) {
          std::string type = "default";
          if (cfg_transition.isMember("type")) {
            type = cfg_transition["type"].asString();
          }
          if (type == "hexstr") {
            const std::string value = cfg_transition["value"].asString();
            if (value == "default") type = "default";
          }
          
          std::string next_state_name;
          if (cfg_transition.isMember("next_state") && !cfg_transition["next_state"].isNull()) {
            next_state_name = cfg_transition["next_state"].asString();
          }
          
          const ParseState *next_state = nullptr;
          if (!next_state_name.empty() && current_parse_states.count(next_state_name) > 0) {
            next_state = current_parse_states[next_state_name];
          }
          
          if (type == "default") {
            parse_state->set_default_switch_case(next_state);
          } else if (type == "hexstr") {
            const std::string value_hexstr = cfg_transition["value"].asString();
            ByteContainer value(value_hexstr);
            
            if (cfg_transition.isMember("mask") && !cfg_transition["mask"].isNull()) {
              ByteContainer mask(cfg_transition["mask"].asString());
              parse_state->add_switch_case_with_mask(value, mask, next_state);
            } else {
              parse_state->add_switch_case(value, next_state);
            }
          }
        }
      }
    }
    
    // Transfer ownership of all ParseState objects to Parser
    // This must be done before setting init_state, so the pointers remain valid
    for (auto &parse_state : parse_states) {
      parser.add_parse_state(std::move(parse_state));
    }
    
    // Set initial state (now that ParseStates are owned by Parser)
    if (cfg_parser.isMember("init_state")) {
      const std::string init_state_name = cfg_parser["init_state"].asString();
      if (current_parse_states.count(init_state_name) > 0) {
        const ParseState *init_state = current_parse_states[init_state_name];
        parser.set_init_state(init_state);
      } else {
        Logger::get()->error("Initial state '{}' not found", init_state_name);
        return 1;
      }
    }
    
    return 0;
  } catch (const std::exception &e) {
    Logger::get()->error("Error initializing parser: {}", e.what());
    return 1;
  }
#else
  Logger::get()->error("JSONCPP not available");
  return 1;
#endif
}

// Helper functions
void ParserInitHelper::add_header_id(const std::string &name, header_id_t header_id) {
  add_new_object(&header_ids_map_, "header", name, header_id);
}

header_id_t ParserInitHelper::get_header_id_cfg(const std::string &name) const {
  return get_object(header_ids_map_, "header", name);
}

int ParserInitHelper::get_field_offset(header_id_t header_id, const std::string &field_name) const {
  const auto &header_type = phv_factory_.get_header_type(header_id);
  auto offset = header_type.get_field_offset(field_name);
  if (offset < 0) {
    throw std::runtime_error(
        "No field '" + field_name + "' can be found in header type '" + header_type.get_name() + "'");
  }
  return offset;
}

size_t ParserInitHelper::get_field_bits(header_id_t header_id, int field_offset) const {
  const HeaderType &header_type = phv_factory_.get_header_type(header_id);
  return header_type.get_bit_width(field_offset);
}

std::tuple<header_id_t, int> ParserInitHelper::field_info(const std::string &header_name,
                                                          const std::string &field_name) const {
  header_id_t header_id = get_header_id_cfg(header_name);
  return std::make_tuple(header_id, get_field_offset(header_id, field_name));
}

void ParserInitHelper::build_expression(const Json::Value &cfg_expr, ArithExpression *expr) {
  // Simplified: not implemented for now
  Logger::get()->warn("build_expression for ArithExpression not fully implemented");
}

void ParserInitHelper::build_expression(const Json::Value &cfg_expr, BoolExpression *expr) {
  // Simplified: not implemented for now
  Logger::get()->warn("build_expression for BoolExpression not fully implemented");
}

void ParserInitHelper::add_primitive_to_action(const Json::Value &cfg_primitive,
                                               ParserActionFn *action_fn) {
  // Simplified: not implemented for now
  Logger::get()->warn("add_primitive_to_action not fully implemented");
}

}  // namespace bm

