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
 * limitations under under the License.
 */

/*
 * Minimal ActionFn and ActionFnEntry implementation for Parser
 * This is a simplified version extracted from actions.h/cpp
 * to avoid dependencies on P4Objects and full action system
 */

#ifndef BM_BM_SIM_PARSER_ACT_H_
#define BM_BM_SIM_PARSER_ACT_H_

#include <string>
#include <vector>
#include <memory>

#include "named_p4object.h"
#include "stateful.h"
#include "data.h"

namespace bm {

class Packet;
class PHV;

// Forward declaration
class ParserActionFn;

// Minimal ActionFnEntry for parser use
// This provides only the functionality needed by parser.cpp
class ParserActionFnEntry {
 public:
  ParserActionFnEntry();
  explicit ParserActionFnEntry(const ParserActionFn *action_fn);

  // Execute the action (simplified version)
  void execute(Packet *pkt) const;

  const ParserActionFn *get_action_fn() const {
    return action_fn;
  }

 private:
  const ParserActionFn *action_fn{nullptr};
};

// Minimal ActionFn for parser use
class ParserActionFn : public NamedP4Object {
  friend class ParserActionFnEntry;

 public:
  ParserActionFn(const std::string &name, p4object_id_t id, size_t num_params);

  // Grab register accesses (needed by parser)
  void grab_register_accesses(RegisterSync *register_sync) const;

 private:
  RegisterSync register_sync{};
  size_t num_params;
  // For simplicity, we don't implement full primitive execution in parser context
  // If needed, this can be expanded later
};

}  // namespace bm

#endif  // BM_BM_SIM_PARSER_ACT_H_
