// Copyright 2011-2026 Google LLC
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

#ifndef IDA_MAIN_PLUGIN_H_
#define IDA_MAIN_PLUGIN_H_

#include <cstddef>
#include <string>

#include "third_party/zynamics/binexport/ida/flow_analysis.h"
#include "third_party/zynamics/binexport/ida/plugin.h"

namespace security::binexport {

class Plugin : public IdaPlugin<Plugin> {
 public:
  static constexpr char kComment[] = "Export to BinDiff binary or text dump";
  static constexpr char kHotKey[] = "";

  bool Init() override;
  bool Run(size_t argument) override;
  void Terminate() override;

  bool alsologtostderr() const { return alsologtostderr_; }
  const std::string& log_filename() const { return log_filename_; }

  bool x86_noreturn_heuristic() const { return x86_noreturn_heuristic_; }

  bool export_comments() const { return export_comments_; }

  TailCalls tail_calls() const { return tail_calls_; }

 private:
  bool alsologtostderr_ = false;
  std::string log_filename_;

  // Whether to use an X86-specific heuristic to identify functions that do not
  // return. See FlowGraph::FindBasicBlockBreaks() for details.
  bool x86_noreturn_heuristic_ = false;

  // Whether the comments, names and references attached to instructions are
  // exported. They are what BinDiff ports from one database to another, and
  // take no part in matching. Collecting them is a large share of an export,
  // so -OBinExportComments:FALSE leaves them out.
  bool export_comments_ = true;

  // What a jump out of a function means for the export, see TailCalls. Set
  // by the plugin option BinExportTailCalls to FOLLOW, FUNCTIONS or CHUNKS.
  TailCalls tail_calls_ = TailCalls::kOutOfChunk;
};

}  // namespace security::binexport

#endif  // IDA_MAIN_PLUGIN_H_
