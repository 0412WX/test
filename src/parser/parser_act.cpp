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
 * This is a simplified version extracted from actions.cpp
 * to avoid dependencies on P4Objects and full action system
 */

#include <parser_act.h>
#include <packet.h>
#include <logger.h>

namespace bm {

// ParserActionFnEntry implementation

ParserActionFnEntry::ParserActionFnEntry()
    : action_fn(nullptr) { }

ParserActionFnEntry::ParserActionFnEntry(const ParserActionFn *action_fn)
    : action_fn(action_fn) { }

void
ParserActionFnEntry::execute(Packet *pkt) const {
  if (!action_fn) return;  // empty action
  // For parser use, we just log that the action was called
  // Full implementation would execute primitives here
  BMLOG_DEBUG_PKT(*pkt, "Parser method call: {}", action_fn->get_name());
  // Note: Full action execution requires ActionEngineState and primitives
  // For parser's basic needs, this simplified version is sufficient
}

// ParserActionFn implementation

ParserActionFn::ParserActionFn(const std::string &name, p4object_id_t id, size_t num_params)
    : NamedP4Object(name, id), num_params(num_params) { }

void
ParserActionFn::grab_register_accesses(RegisterSync *rs) const {
  rs->merge_from(register_sync);
}

}  // namespace bm
