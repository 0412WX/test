/* Copyright 2013-present Barefoot Networks, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "pipeline_config.h"

#include <jsoncpp/json.h>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <set>
#include <map>

namespace bm {

namespace {

// Helper class for exception handling
class json_exception : public std::exception {
 public:
  explicit json_exception(const std::string &error_string)
      : error_string(error_string) {}

  const char *what() const noexcept override {
    return error_string.c_str();
  }

 private:
  std::string error_string;
};

// Helper to check for duplicate IDs
class DupIdChecker {
 public:
  explicit DupIdChecker(const std::string &object_type)
      : object_type(object_type) {}

  void add(p4object_id_t id) {
    if (ids.count(id) > 0) {
      throw json_exception("Duplicate " + object_type + " id: " +
                          std::to_string(id));
    }
    ids.insert(id);
  }

 private:
  std::string object_type;
  std::set<p4object_id_t> ids;
};

}  // namespace

PipelineConfig::PipelineConfig(PHVFactory &phv_factory)
    : phv_factory(phv_factory),
      outstream(&std::cout),
      verbose_output(false) {}

int PipelineConfig::init_from_json(const std::string &json_path,
                                   LookupStructureFactory *lookup_factory) {
  std::ifstream fs(json_path, std::ios::in);
  if (!fs) {
    if (outstream) {
      *outstream << "Error: Could not open JSON file: " << json_path << "\n";
    }
    return 1;
  }

  return init_from_stream(&fs, lookup_factory);
}

int PipelineConfig::init_from_stream(std::istream *is,
                                     LookupStructureFactory *lookup_factory) {
  if (!is || !(*is)) {
    if (outstream) {
      *outstream << "Error: Invalid input stream\n";
    }
    return 1;
  }

  Json::Value root;
  Json::CharReaderBuilder builder;
  std::string errs;

  if (!Json::parseFromStream(builder, *is, &root, &errs)) {
    if (outstream) {
      *outstream << "Error parsing JSON: " << errs << "\n";
    }
    return 1;
  }

  return do_init(root, lookup_factory);
}

int PipelineConfig::do_init(const Json::Value &root,
                            LookupStructureFactory *lookup_factory) {
  try {
    // Check JSON version (optional - some JSON files may not have these fields)
    // if (!root.isMember("version") || !root.isMember("program")) {
    //   throw json_exception("Invalid JSON format: missing version or program");
    // }

    // Initialize components in order
    // Note: This is a simplified version focusing on pipeline initialization
    
    // Initialize actions
    if (root.isMember("actions")) {
      init_actions(root);
    }

    // Initialize pipelines (includes tables, conditionals, control actions)
    if (root.isMember("pipelines")) {
      init_pipelines(root, lookup_factory);
    }

    if (outstream && verbose_output) {
      *outstream << "Pipeline initialization successful\n";
    }

    return 0;

  } catch (const json_exception &e) {
    if (outstream) {
      *outstream << "JSON Error: " << e.what() << "\n";
    }
    return 1;
  } catch (const std::exception &e) {
    if (outstream) {
      *outstream << "Error: " << e.what() << "\n";
    }
    return 1;
  }
}

void PipelineConfig::init_actions(const Json::Value &root) {
  DupIdChecker dup_id_checker("action");
  const Json::Value &cfg_actions = root["actions"];

  for (const auto &cfg_action : cfg_actions) {
    const std::string action_name = cfg_action["name"].asString();
    p4object_id_t action_id = cfg_action["id"].asInt();
    dup_id_checker.add(action_id);

    auto action = std::unique_ptr<ActionFn>(
        new ActionFn(action_name, action_id, 0));  // Note: param count set later

    // Parse action primitives
    if (cfg_action.isMember("primitives")) {
      const Json::Value &cfg_primitives = cfg_action["primitives"];
      for (const auto &cfg_primitive : cfg_primitives) {
        const std::string primitive_name = cfg_primitive["op"].asString();
        
        // Get primitive implementation
        ActionPrimitive_ *primitive = get_primitive(primitive_name);
        if (!primitive) {
          if (outstream && verbose_output) {
            *outstream << "Warning: Unknown primitive '" << primitive_name
                      << "' in action '" << action_name << "'\n";
          }
          continue;
        }

        // Note: In a full implementation, we would parse parameters here
        // For now, we just register the primitive
      }
    }

    // Parse runtime data (action parameters)
    if (cfg_action.isMember("runtime_data")) {
      const Json::Value &runtime_data = cfg_action["runtime_data"];
      // Note: parameter parsing would go here
      (void)runtime_data;  // suppress unused warning
    }

    add_action(action_id, std::move(action));
  }
}

void PipelineConfig::init_pipelines(const Json::Value &root,
                                    LookupStructureFactory *lookup_factory) {
  DupIdChecker dup_id_checker("pipeline");
  const Json::Value &cfg_pipelines = root["pipelines"];

  for (const auto &cfg_pipeline : cfg_pipelines) {
    const std::string pipeline_name = cfg_pipeline["name"].asString();
    p4object_id_t pipeline_id = cfg_pipeline["id"].asInt();
    dup_id_checker.add(pipeline_id);

    // Initialize action profiles
    if (cfg_pipeline.isMember("action_profiles")) {
      DupIdChecker dup_id_checker_act_prof("action profile");
      const auto &cfg_act_profs = cfg_pipeline["action_profiles"];
      
      for (const auto &cfg_act_prof : cfg_act_profs) {
        const auto act_prof_name = cfg_act_prof["name"].asString();
        const auto act_prof_id = cfg_act_prof["id"].asInt();
        dup_id_checker_act_prof.add(act_prof_id);
        
        bool with_selection = cfg_act_prof.isMember("selector");
        
        auto action_profile = std::unique_ptr<ActionProfile>(
            new ActionProfile(act_prof_name, act_prof_id, with_selection));
        
        add_action_profile(act_prof_name, std::move(action_profile));
      }
    }

    // Initialize tables
    if (cfg_pipeline.isMember("tables")) {
      DupIdChecker dup_id_checker_table("table");
      const Json::Value &cfg_tables = cfg_pipeline["tables"];

      for (const auto &cfg_table : cfg_tables) {
        const std::string table_name = cfg_table["name"].asString();
        p4object_id_t table_id = cfg_table["id"].asInt();
        dup_id_checker_table.add(table_id);

        // Parse match key
        MatchKeyBuilder key_builder;
        if (cfg_table.isMember("key")) {
          const Json::Value &cfg_match_key = cfg_table["key"];
          
          // Build a map from header name to header ID from the root JSON
          std::map<std::string, header_id_t> header_name_to_id;
          if (root.isMember("headers")) {
            for (const auto &header : root["headers"]) {
              if (header.isMember("name") && header.isMember("id")) {
                std::string h_name = header["name"].asString();
                header_id_t h_id = header["id"].asInt();
                header_name_to_id[h_name] = h_id;
              }
            }
          }
          
          for (const auto &key_field : cfg_match_key) {
            if (!key_field.isMember("target")) continue;
            
            const Json::Value &target = key_field["target"];
            if (!target.isArray() || target.size() < 2) continue;
            
            std::string header_name = target[0].asString();
            std::string field_name = target[1].asString();
            
            // Get header ID from map
            auto it = header_name_to_id.find(header_name);
            if (it == header_name_to_id.end()) {
              if (outstream) {
                *outstream << "Warning: Header '" << header_name << "' not found for table '"
                          << table_name << "'\n";
              }
              continue;
            }
            header_id_t header_id = it->second;
            
            // Get field info from header type
            const HeaderType &header_type = phv_factory.get_header_type(header_id);
            int field_offset = -1;
            size_t field_bitwidth = 0;
            
            // Find field in header type
            for (int i = 0; i < header_type.get_num_fields(); i++) {
              if (header_type.get_field_name(i) == field_name) {
                field_offset = i;
                field_bitwidth = header_type.get_bit_width(i);
                break;
              }
            }
            
            if (field_offset < 0 || field_bitwidth == 0) {
              if (outstream) {
                *outstream << "Warning: Field '" << field_name << "' not found in header '"
                          << header_name << "' for table '" << table_name << "'\n";
              }
              continue;
            }
            
            // Determine match type
            std::string match_type_str = key_field.get("match_type", "exact").asString();
            MatchKeyParam::Type match_type = MatchKeyParam::Type::EXACT;
            if (match_type_str == "lpm") {
              match_type = MatchKeyParam::Type::LPM;
            } else if (match_type_str == "ternary") {
              match_type = MatchKeyParam::Type::TERNARY;
            } else if (match_type_str == "range") {
              match_type = MatchKeyParam::Type::RANGE;
            } else if (match_type_str == "valid") {
              match_type = MatchKeyParam::Type::VALID;
            }
            
            // Add field to key builder
            key_builder.push_back_field(header_id, field_offset, field_bitwidth, match_type, field_name);
          }
        }

        const std::string match_type = cfg_table.isMember("match_type") ?
            cfg_table["match_type"].asString() : "exact";
        const std::string table_type = cfg_table.isMember("type") ?
            cfg_table["type"].asString() : "simple";
        const int table_size = cfg_table.isMember("max_size") ?
            cfg_table["max_size"].asInt() : 512;

        const bool with_counters = cfg_table.isMember("with_counters") &&
            cfg_table["with_counters"].asBool();
        const bool with_ageing = cfg_table.isMember("support_timeout") &&
            cfg_table["support_timeout"].asBool();

        // Create table based on type
        std::unique_ptr<MatchActionTable> table;
        
        if (table_type == "simple") {
          table = MatchActionTable::create_match_action_table<MatchTable>(
              match_type, table_name, table_id, table_size, key_builder,
              with_counters, with_ageing, lookup_factory);
        } else if (table_type == "indirect") {
          table = MatchActionTable::create_match_action_table<MatchTableIndirect>(
              match_type, table_name, table_id, table_size, key_builder,
              with_counters, with_ageing, lookup_factory);
        } else if (table_type == "indirect_ws") {
          table = MatchActionTable::create_match_action_table<MatchTableIndirectWS>(
              match_type, table_name, table_id, table_size, key_builder,
              with_counters, with_ageing, lookup_factory);
        } else {
          throw json_exception("Invalid table type: " + table_type);
        }

        add_match_action_table(table_name, std::move(table));
      }
    }

    // Initialize conditionals
    if (cfg_pipeline.isMember("conditionals")) {
      DupIdChecker dup_id_checker_condition("condition");
      const auto &cfg_conditionals = cfg_pipeline["conditionals"];

      for (const auto &cfg_conditional : cfg_conditionals) {
        const std::string conditional_name = cfg_conditional["name"].asString();
        p4object_id_t conditional_id = cfg_conditional["id"].asInt();
        dup_id_checker_condition.add(conditional_id);

        auto conditional = std::unique_ptr<Conditional>(
            new Conditional(conditional_name, conditional_id));

        // Build expression
        if (cfg_conditional.isMember("expression")) {
          const auto &cfg_expression = cfg_conditional["expression"];
          build_expression(cfg_expression, conditional.get());
          conditional->build();
        }

        add_conditional(conditional_name, std::move(conditional));
      }
    }

    // Initialize control action calls
    if (cfg_pipeline.isMember("action_calls")) {
      const auto &cfg_control_actions = cfg_pipeline["action_calls"];

      for (const auto &cfg_control_action : cfg_control_actions) {
        auto control_action_name = cfg_control_action["name"].asString();
        auto control_action_id = static_cast<p4object_id_t>(
            cfg_control_action["id"].asInt());

        auto control_action = std::unique_ptr<ControlAction>(
            new ControlAction(control_action_name, control_action_id));

        // Link to action
        if (cfg_control_action.isMember("action_id")) {
          auto action_id = static_cast<p4object_id_t>(
              cfg_control_action["action_id"].asInt());
          auto action_fn = get_action_by_id(action_id);
          if (action_fn) {
            control_action->set_action(action_fn);
          }
        }

        add_control_action(control_action_name, std::move(control_action));
      }
    }

    // Resolve next nodes for tables
    if (cfg_pipeline.isMember("tables")) {
      const Json::Value &cfg_tables = cfg_pipeline["tables"];

      for (const auto &cfg_table : cfg_tables) {
        const std::string table_name = cfg_table["name"].asString();
        MatchActionTable *mat = get_match_action_table(table_name);
        if (!mat) continue;

        MatchTableAbstract *table = mat->get_match_table();

        // Set action next nodes
        if (cfg_table.isMember("next_tables")) {
          const Json::Value &cfg_next_nodes = cfg_table["next_tables"];
          
          // Process actions
          std::string actions_key = cfg_table.isMember("action_ids") ? 
              "action_ids" : "actions";
          
          if (cfg_table.isMember(actions_key)) {
            const Json::Value &cfg_actions = cfg_table[actions_key];
            
            for (const auto &cfg_action : cfg_actions) {
              p4object_id_t action_id = 0;
              std::string action_name;
              
              if (actions_key == "action_ids") {
                action_id = cfg_action.asInt();
                ActionFn *action = get_action_by_id(action_id);
                if (action) {
                  action_name = action->get_name();
                }
              } else {
                action_name = cfg_action.asString();
                // Find action by name (simplified)
              }

              if (cfg_next_nodes.isMember(action_name) &&
                  !cfg_next_nodes[action_name].isNull()) {
                const std::string next_node_name =
                    cfg_next_nodes[action_name].asString();
                ControlFlowNode *next_node = get_control_node(next_node_name);
                if (next_node && action_id != 0) {
                  table->set_next_node(action_id, next_node);
                }
              }

              // Add action to table
              if (!action_name.empty()) {
                ActionFn *action = get_action_by_id(action_id);
                if (action) {
                  add_action_to_table(table_name, action_name, action);
                }
              }
            }
          }

          // Set hit/miss next nodes
          if (cfg_next_nodes.isMember("__HIT__") &&
              !cfg_next_nodes["__HIT__"].isNull()) {
            const std::string next_node_name = cfg_next_nodes["__HIT__"].asString();
            ControlFlowNode *next_node = get_control_node(next_node_name);
            if (next_node) {
              table->set_next_node_hit(next_node);
            }
          }

          if (cfg_next_nodes.isMember("__MISS__") &&
              !cfg_next_nodes["__MISS__"].isNull()) {
            const std::string next_node_name = cfg_next_nodes["__MISS__"].asString();
            ControlFlowNode *next_node = get_control_node(next_node_name);
            if (next_node) {
              table->set_next_node_miss(next_node);
            }
          }
        }
      }
    }

    // Resolve next nodes for conditionals
    if (cfg_pipeline.isMember("conditionals")) {
      const auto &cfg_conditionals = cfg_pipeline["conditionals"];

      for (const auto &cfg_conditional : cfg_conditionals) {
        auto conditional_name = cfg_conditional["name"].asString();
        auto conditional = get_conditional(conditional_name);
        if (!conditional) continue;

        if (cfg_conditional.isMember("true_next") &&
            !cfg_conditional["true_next"].isNull()) {
          const std::string next_node_name =
              cfg_conditional["true_next"].asString();
          ControlFlowNode *next_node = get_control_node(next_node_name);
          if (next_node) {
            conditional->set_next_node_if_true(next_node);
          }
        }

        if (cfg_conditional.isMember("false_next") &&
            !cfg_conditional["false_next"].isNull()) {
          const std::string next_node_name =
              cfg_conditional["false_next"].asString();
          ControlFlowNode *next_node = get_control_node(next_node_name);
          if (next_node) {
            conditional->set_next_node_if_false(next_node);
          }
        }
      }
    }

    // Resolve next nodes for control actions
    if (cfg_pipeline.isMember("action_calls")) {
      const auto &cfg_control_actions = cfg_pipeline["action_calls"];

      for (const auto &cfg_control_action : cfg_control_actions) {
        auto control_action_name = cfg_control_action["name"].asString();
        auto control_action = control_actions_map[control_action_name].get();
        if (!control_action) continue;

        if (cfg_control_action.isMember("next_node") &&
            !cfg_control_action["next_node"].isNull()) {
          const std::string next_node_name =
              cfg_control_action["next_node"].asString();
          ControlFlowNode *next_node = get_control_node(next_node_name);
          if (next_node) {
            control_action->set_next_node(next_node);
          }
        }
      }
    }

    // Create pipeline with first node
    ControlFlowNode *first_node = nullptr;
    if (cfg_pipeline.isMember("init_table") &&
        !cfg_pipeline["init_table"].isNull()) {
      const std::string first_node_name = cfg_pipeline["init_table"].asString();
      first_node = get_control_node(first_node_name);
    }

    auto pipeline = std::unique_ptr<Pipeline>(
        new Pipeline(pipeline_name, pipeline_id, first_node));
    add_pipeline(pipeline_name, std::move(pipeline));
  }
}

void PipelineConfig::build_expression(const Json::Value &json_expression,
                                      Expression *expr) {
  // Note: This is a placeholder for expression building
  // Full implementation would parse the expression tree from JSON
  (void)json_expression;
  (void)expr;
  
  if (outstream && verbose_output) {
    *outstream << "Warning: Expression building not fully implemented\n";
  }
}

ActionPrimitive_ *PipelineConfig::get_primitive(const std::string &name) {
  // Check if primitive already exists
  auto it = primitives.find(name);
  if (it != primitives.end()) {
    return it->second.get();
  }

  // Try to get from global registry
  auto primitive = ActionOpcodesMap::get_instance()->get_primitive(name);
  if (primitive) {
    ActionPrimitive_ *ptr = primitive.get();
    primitives[name] = std::move(primitive);
    return ptr;
  }

  return nullptr;
}

// Add helper functions
void PipelineConfig::add_action(p4object_id_t id, std::unique_ptr<ActionFn> action) {
  actions_map[id] = std::move(action);
}

void PipelineConfig::add_action_to_table(const std::string &table_name,
                                         const std::string &action_name,
                                         ActionFn *action) {
  t_actions_map[std::make_pair(table_name, action_name)] = action;
}

void PipelineConfig::add_match_action_table(const std::string &name,
                                            std::unique_ptr<MatchActionTable> table) {
  add_control_node(name, table.get());
  match_action_tables_map[name] = std::move(table);
}

void PipelineConfig::add_action_profile(const std::string &name,
                                        std::unique_ptr<ActionProfile> action_profile) {
  action_profiles_map[name] = std::move(action_profile);
}

void PipelineConfig::add_conditional(const std::string &name,
                                     std::unique_ptr<Conditional> conditional) {
  add_control_node(name, conditional.get());
  conditionals_map[name] = std::move(conditional);
}

void PipelineConfig::add_control_action(const std::string &name,
                                        std::unique_ptr<ControlAction> control_action) {
  add_control_node(name, control_action.get());
  control_actions_map[name] = std::move(control_action);
}

void PipelineConfig::add_control_node(const std::string &name, ControlFlowNode *node) {
  control_nodes_map[name] = node;
}

void PipelineConfig::add_pipeline(const std::string &name,
                                  std::unique_ptr<Pipeline> pipeline) {
  pipelines_map[name] = std::move(pipeline);
}

// Get helper functions
Pipeline *PipelineConfig::get_pipeline(const std::string &name) const {
  auto it = pipelines_map.find(name);
  return (it != pipelines_map.end()) ? it->second.get() : nullptr;
}

ActionFn *PipelineConfig::get_action_by_id(p4object_id_t id) const {
  auto it = actions_map.find(id);
  return (it != actions_map.end()) ? it->second.get() : nullptr;
}

ActionFn *PipelineConfig::get_action(const std::string &table_name,
                                     const std::string &action_name) const {
  auto it = t_actions_map.find(std::make_pair(table_name, action_name));
  return (it != t_actions_map.end()) ? it->second : nullptr;
}

MatchActionTable *PipelineConfig::get_match_action_table(const std::string &name) const {
  auto it = match_action_tables_map.find(name);
  return (it != match_action_tables_map.end()) ? it->second.get() : nullptr;
}

Conditional *PipelineConfig::get_conditional(const std::string &name) const {
  auto it = conditionals_map.find(name);
  return (it != conditionals_map.end()) ? it->second.get() : nullptr;
}

ControlFlowNode *PipelineConfig::get_control_node(const std::string &name) const {
  auto it = control_nodes_map.find(name);
  return (it != control_nodes_map.end()) ? it->second : nullptr;
}

ActionProfile *PipelineConfig::get_action_profile_cfg(const std::string &name) const {
  auto it = action_profiles_map.find(name);
  if (it == action_profiles_map.end()) {
    throw json_exception("Action profile not found: " + name);
  }
  return it->second.get();
}

ControlFlowNode *PipelineConfig::get_control_node_cfg(const std::string &name) const {
  auto it = control_nodes_map.find(name);
  if (it == control_nodes_map.end()) {
    throw json_exception("Control node not found: " + name);
  }
  return it->second;
}

void PipelineConfig::reset_state() {
  // Reset state for all components
  for (auto &p : match_action_tables_map) {
    p.second->get_match_table()->reset_state();
  }
}

}  // namespace bm

