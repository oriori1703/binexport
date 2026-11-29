// Copyright 2021-2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef IDA_FLOW_ANALYSIS_H_
#define IDA_FLOW_ANALYSIS_H_

#include <string>

#include "third_party/absl/container/btree_map.h"
#include "third_party/absl/status/status.h"
#include "third_party/zynamics/binexport/call_graph.h"
#include "third_party/zynamics/binexport/entry_point.h"
#include "third_party/zynamics/binexport/flow_graph.h"
#include "third_party/zynamics/binexport/instruction.h"
#include "third_party/zynamics/binexport/util/types.h"
#include "third_party/zynamics/binexport/writer.h"

namespace security::binexport {

// TODO(cblichmann): Use CacheString
using ModuleMap = absl::btree_map<Address, std::string>;

// Creates a map "function address" -> "module name"
ModuleMap InitModuleMap();

// What a jump that leaves the code it is in means for the export.
enum class TailCalls {
  // Nothing: the code it jumps to becomes part of the function that jumps,
  // and of every other function that jumps there.
  kFollow,
  // A jump to the start of another function is a call that does not come
  // back. This relies on the function starts being the same for the same
  // code, which they are in a database whose function boundaries have been
  // normalized, and often are not in one IDA analyzed by itself.
  kToFunctionStart,
  // A jump out of the function or function chunk it is in is such a call, and
  // what it jumps to is a function of the export. This does not depend on
  // whether IDA made the target a function, a chunk, or neither.
  kOutOfChunk,
};

absl::Status AnalyzeFlowIda(EntryPoints* entry_points, const ModuleMap& modules,
                            Writer* writer, detego::Instructions* instructions,
                            FlowGraph* flow_graph, CallGraph* call_graph,
                            FlowGraph::NoReturnHeuristic noreturn_heuristic,
                            bool export_comments = true,
                            TailCalls tail_calls = TailCalls::kOutOfChunk);

}  // namespace security::binexport

#endif  // IDA_FLOW_ANALYSIS_H_
