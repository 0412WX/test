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

//! @file pipeline_config.h
//! Pipeline configuration and initialization from JSON

#ifndef BM_BM_SIM_PIPELINE_CONFIG_H_
#define BM_BM_SIM_PIPELINE_CONFIG_H_

#include <memory>
#include <string>
#include <unordered_map>
#include <iosfwd>

#include "pipeline.h"
#include "tables.h"
#include "conditionals.h"
#include "control_action.h"
#include "action/actions.h"
#include "action/action_profile.h"
#include "lookup/match_units.h"
#include "phv.h"

// forward declaration of Json::Value
namespace Json {
class Value;
}

namespace bm {

//! PipelineConfig handles initialization of pipeline components from JSON
//! configuration files. It provides a simplified interface for loading and
//! initializing pipelines without requiring the full P4Objects infrastructure.
class PipelineConfig {
 public:
  //! Constructor
  //! @param phv_factory Reference to PHV factory for creating packet headers
  explicit PipelineConfig(PHVFactory &phv_factory);

  //! Initialize pipeline from JSON file
  //! @param json_path Path to JSON configuration file
  //! @param lookup_factory Factory for creating lookup structures
  //! @return 0 on success, non-zero on error
  int init_from_json(const std::string &json_path,
                     LookupStructureFactory *lookup_factory = nullptr);

  //! Initialize pipeline from input stream
  //! @param is Input stream containing JSON configuration
  //! @param lookup_factory Factory for creating lookup structures
  //! @return 0 on success, non-zero on error
  int init_from_stream(std::istream *is,
                       LookupStructureFactory *lookup_factory = nullptr);

  //! Get pipeline by name
  //! @param name Pipeline name
  //! @return Pointer to pipeline, or nullptr if not found
  Pipeline *get_pipeline(const std::string &name) const;

  //! Get action by ID
  //! @param id Action ID
  //! @return Pointer to action, or nullptr if not found
  ActionFn *get_action_by_id(p4object_id_t id) const;

  //! Get action by table and action name
  //! @param table_name Table name
  //! @param action_name Action name
  //! @return Pointer to action, or nullptr if not found
  ActionFn *get_action(const std::string &table_name,
                       const std::string &action_name) const;

  //! Get match-action table by name
  //! @param name Table name
  //! @return Pointer to match-action table, or nullptr if not found
  MatchActionTable *get_match_action_table(const std::string &name) const;

  //! Get conditional by name
  //! @param name Conditional name
  //! @return Pointer to conditional, or nullptr if not found
  Conditional *get_conditional(const std::string &name) const;

  //! Get control flow node by name
  //! @param name Node name
  //! @return Pointer to control flow node, or nullptr if not found
  ControlFlowNode *get_control_node(const std::string &name) const;

  //! Reset all pipeline state
  void reset_state();

  //! Get PHV factory
  PHVFactory &get_phv_factory() { return phv_factory; }

  PipelineConfig(const PipelineConfig &) = delete;
  PipelineConfig &operator=(const PipelineConfig &) = delete;

 private:
  // Initialization helper functions
  int do_init(const Json::Value &root, LookupStructureFactory *lookup_factory);
  
  void init_actions(const Json::Value &root);
  void init_pipelines(const Json::Value &root, LookupStructureFactory *lookup_factory);
  
  // Helper functions for adding objects
  void add_action(p4object_id_t id, std::unique_ptr<ActionFn> action);
  void add_action_to_table(const std::string &table_name,
                          const std::string &action_name, ActionFn *action);
  void add_match_action_table(const std::string &name,
                             std::unique_ptr<MatchActionTable> table);
  void add_action_profile(const std::string &name,
                         std::unique_ptr<ActionProfile> action_profile);
  void add_conditional(const std::string &name,
                      std::unique_ptr<Conditional> conditional);
  void add_control_action(const std::string &name,
                         std::unique_ptr<ControlAction> control_action);
  void add_control_node(const std::string &name, ControlFlowNode *node);
  void add_pipeline(const std::string &name, std::unique_ptr<Pipeline> pipeline);

  // Helper functions for getting objects during configuration
  ActionProfile *get_action_profile_cfg(const std::string &name) const;
  ControlFlowNode *get_control_node_cfg(const std::string &name) const;
  
  // Expression building (simplified version)
  void build_expression(const Json::Value &json_expression, Expression *expr);

  // Primitive registration
  ActionPrimitive_ *get_primitive(const std::string &name);

 private:
  PHVFactory &phv_factory;

  // Storage for pipeline objects
  std::unordered_map<p4object_id_t, std::unique_ptr<ActionFn>> actions_map;
  
  using table_action_pair = std::pair<std::string, std::string>;
  struct TableActionPairKeyHash {
    std::size_t operator()(const table_action_pair &p) const {
      return std::hash<std::string>{}(p.first) ^ 
             (std::hash<std::string>{}(p.second) << 1);
    }
  };
  std::unordered_map<table_action_pair, ActionFn *, TableActionPairKeyHash>
      t_actions_map;

  std::unordered_map<std::string, std::unique_ptr<MatchActionTable>>
      match_action_tables_map;
  std::unordered_map<std::string, std::unique_ptr<ActionProfile>>
      action_profiles_map;
  std::unordered_map<std::string, std::unique_ptr<Conditional>>
      conditionals_map;
  std::unordered_map<std::string, std::unique_ptr<ControlAction>>
      control_actions_map;
  std::unordered_map<std::string, ControlFlowNode *> control_nodes_map;
  std::unordered_map<std::string, std::unique_ptr<Pipeline>> pipelines_map;

  // Primitives map
  std::unordered_map<std::string, std::unique_ptr<ActionPrimitive_>> primitives;

  // Error/status output
  std::ostream *outstream;
  bool verbose_output;
};

}  // namespace bm

#endif  // BM_BM_SIM_PIPELINE_CONFIG_H_

