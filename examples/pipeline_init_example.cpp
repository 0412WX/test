/* Copyright 2013-present Barefoot Networks, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! @file pipeline_init_example.cpp
//! Example demonstrating how to use Parser and PipelineConfig together
//! to parse packets from a PCAP file and process them through the pipeline.

#include <iostream>
#include <memory>
#include <string>
#include <vector>

// Pipeline includes
#include "pipeline_config.h"
#include "phv.h"
#include "lookup/lookup_structures.h"

// Parser and Packet includes
#include <parser/parser.h>
#include <packet/packet.h>
#include <packet/packet_buffer.h>
#include <phv/phv_source.h>
#include <error/parser_error.h>

// Utils
#include "pcap_reader.h"
#include <utils/logger.h>

using namespace bm;

int main(int argc, char *argv[]) {
  if (argc < 3) {
    std::cerr << "Usage: " << argv[0] << " <json_config_file> <pcap_file>" << std::endl;
    return 1;
  }

  std::string json_path = argv[1];
  std::string pcap_path = argv[2];

  std::cout << "=== Pipeline Initialization & Packet Processing Example ===" << std::endl;
  std::cout << "Configuration: " << json_path << std::endl;
  std::cout << "PCAP File:     " << pcap_path << std::endl;

  // 1. Load packets from PCAP file
  std::cout << "\n[1/5] Loading PCAP..." << std::endl;
  std::vector<pcap::Record> records;
  try {
    records = pcap::read_pcap_file(pcap_path);
    std::cout << "✓ Loaded " << records.size() << " packets." << std::endl;
  } catch (const std::exception &e) {
    std::cerr << "Error loading PCAP: " << e.what() << std::endl;
    return 1;
  }

  if (records.empty()) {
    std::cerr << "Warning: No packets found in PCAP file." << std::endl;
  }

  // 2. Setup PHV Factory and Source
  // PHVFactory is shared between Parser (defines headers) and Pipeline (uses headers)
  std::cout << "[2/5] Setting up PHV Factory..." << std::endl;
  PHVFactory phv_factory;
  
  auto phv_source = PHVSourceIface::make_phv_source();
  phv_source->set_phv_factory(0, &phv_factory);

  // 3. Initialize Parser
  // This is crucial: Parser initialization loads "header_types" and "headers" 
  // from the JSON into the PHVFactory.
  std::cout << "[3/5] Initializing Parser..." << std::endl;
  auto error_codes = ErrorCodeMap::make_with_core();
  Parser parser("parser", 0, &error_codes);
  if (parser.init_from_json_file(json_path, phv_factory, "parser") != 0) {
    std::cerr << "Error: Failed to initialize parser from JSON" << std::endl;
    return 1;
  }
  std::cout << "✓ Parser initialized successfully." << std::endl;

  // 4. Initialize Pipeline Config
  // This loads the pipelines (ingress/egress), tables, actions, etc.
  std::cout << "[4/5] Initializing Pipeline Config..." << std::endl;
  PipelineConfig pipeline_config(phv_factory);
  LookupStructureFactory lookup_factory; // Default lookup factory

  int status = pipeline_config.init_from_json(json_path, &lookup_factory);
  if (status != 0) {
    std::cerr << "Error: Failed to initialize pipeline (status=" << status << ")" << std::endl;
    return 1;
  }
  std::cout << "✓ Pipeline configuration initialized." << std::endl;

  // Enable logging to see pipeline internal processing

  

  std::cout << "[Info] Adding manual table entry..." << std::endl;
  
  // 获取表对象 (确保名称与 JSON 中的一致)
  MatchActionTable *mat = pipeline_config.get_match_action_table("MyIngress.forward");
  if (mat) {
      MatchTable *table = dynamic_cast<MatchTable*>(mat->get_match_table());
      if (table) {
          // 添加多个表条目以匹配不同的 IP 地址
          // 从日志中看到数据包的 dstAddr 是 c0a80102 (192.168.1.2)
          
          // 条目1: 匹配 192.168.1.2 (c0a80102)
          std::string key_bytes1 = std::string("\xc0\xa8\x01\x02", 4);
          std::vector<MatchKeyParam> match_key1;
          match_key1.emplace_back(MatchKeyParam::Type::EXACT, key_bytes1);
          
          // 条目2: 匹配 10.0.0.1 (0a000001) - 作为示例
          std::string key_bytes2 = std::string("\x0a\x00\x00\x01", 4);
          std::vector<MatchKeyParam> match_key2;
          match_key2.emplace_back(MatchKeyParam::Type::EXACT, key_bytes2);

          // 2. 获取动作 (Action): MyIngress.drop
          // 首先尝试通过表名和动作名获取
          ActionFn *action = pipeline_config.get_action("MyIngress.forward", "MyIngress.drop");
          
          // 如果失败，尝试通过 action_id 获取（从 JSON 中看到 action_id 是 0）
          if (!action) {
              action = pipeline_config.get_action_by_id(0);
              std::cout << "  -> Using get_action_by_id(0) as fallback" << std::endl;
          }
          
          if (action) {
              std::cout << "  -> Found action: " << action->get_name() << " (id: " << action->get_id() << ")" << std::endl;
              
              // 确保动作的 next_node 已设置（避免 get_next_node 使用 at() 时抛出异常）
              // 如果 JSON 中 next_tables 是 null，我们需要设置一个默认值
              table->set_next_node(action->get_id(), nullptr);
              std::cout << "  -> Set next_node for action to nullptr" << std::endl;
              
              // 添加条目1: 192.168.1.2 (匹配实际数据包)
              ActionData action_data1; // drop 动作没有参数，留空
              entry_handle_t handle1;
              MatchErrorCode rc1 = table->add_entry(match_key1, action, std::move(action_data1), &handle1);
              if (rc1 == MatchErrorCode::SUCCESS) {
                  std::cout << "  -> Entry 1 added successfully! (192.168.1.2 -> Handle: " << handle1 << ")" << std::endl;
              } else {
                  std::cerr << "  -> Failed to add entry 1. Error code: " << static_cast<int>(rc1) << std::endl;
              }
              
              // 添加条目2: 10.0.0.1 (作为示例)
              ActionData action_data2; // drop 动作没有参数，留空
              entry_handle_t handle2;
              MatchErrorCode rc2 = table->add_entry(match_key2, action, std::move(action_data2), &handle2);
              if (rc2 == MatchErrorCode::SUCCESS) {
                  std::cout << "  -> Entry 2 added successfully! (10.0.0.1 -> Handle: " << handle2 << ")" << std::endl;
              } else {
                  std::cerr << "  -> Failed to add entry 2. Error code: " << static_cast<int>(rc2) << std::endl;
              }
          } else {
              std::cerr << "  -> Warning: Action 'MyIngress.drop' not found. Skipping entry addition." << std::endl;
          }
      } else {
          std::cerr << "  -> Warning: Table 'MyIngress.forward' is not a simple MatchTable. Skipping entry addition." << std::endl;
      }
  } else {
      std::cerr << "  -> Warning: Table 'MyIngress.forward' not found. Skipping entry addition." << std::endl;
  }


  Logger::set_logger_console();
  Logger::set_log_level(Logger::LogLevel::TRACE);

  // Try to retrieve the ingress pipeline
  Pipeline *ingress_pipeline = pipeline_config.get_pipeline("ingress");
  if (ingress_pipeline) {
    std::cout << "  Found ingress pipeline: " << ingress_pipeline->get_name() << std::endl;
    
    // List all tables in the pipeline for diagnosis
    std::cout << "\n  [Diagnosis] Listing all tables in pipeline:" << std::endl;
    // Note: We can't easily enumerate all tables from PipelineConfig,
    // but we can check common table names or rely on logs during processing
    std::cout << "  (Table information will be shown during packet processing)" << std::endl;
  } else {
    std::cout << "  Warning: 'ingress' pipeline not found in configuration." << std::endl;
  }


  
  size_t processed_count = 0;

  for (size_t i = 0; i < records.size(); ++i) {
    const auto &rec = records[i];

    // Create a Packet Buffer
    // Note: Extra padding is sometimes needed for deparsing/resizing
    const size_t buf_size = rec.data.size() * 2 + 64;
    PacketBuffer buffer(buf_size, reinterpret_cast<const char*>(rec.data.data()), rec.data.size());

    // Create the Packet object
    // device_id=0, cxt_id=0, ingress_port=1, packet_id=i//???????????
    Packet pkt = Packet::make_new( 0, 1, i, 0,
                                  rec.data.size(), 
                                  std::move(buffer), 
                                  phv_source.get());

    // Step A: Parse the packet
    parser.parse(&pkt);

    // Step B: Apply Ingress Pipeline (if available)
    if (ingress_pipeline) {
      std::cout << "\n[Packet " << i << "] Size: " << pkt.get_ingress_length() << std::endl;
      std::cout << "  ========================================" << std::endl;
      std::cout << "  Starting Ingress Pipeline Processing..." << std::endl;
      std::cout << "  ========================================" << std::endl;

      // --- 修正后的 PHV 打印逻辑 (调试用) ---
      // 尝试获取 standard_metadata (V1Model 常用)
      // 注意：你需要确定你的 JSON 里这个 header 叫什么名字，通常是 "standard_metadata"
      const auto *phv = pkt.get_phv();
      if (phv && phv->has_header("standard_metadata")) {
          const auto &meta = phv->get_header("standard_metadata");
          // 只有直接访问 Data 才是最安全的，但需要知道 field offset。
          // 简单起见，我们只打印 Log，不做复杂的 C++ 字段反射，除非你非常确定字段名
          std::cout << "  (PHV Metadata 可访问)" << std::endl;
      }

      // 核心：执行流水线
      // 注意：Pipeline::apply() 内部会使用 BMLOG_DEBUG_PKT 和 BMLOG_TRACE_PKT
      // 来记录处理过程，包括：
      // - Pipeline 开始/结束
      // - 每个 Table 的应用
      // - 条件判断
      // - Action 执行
      // 这些日志会通过 Logger 系统输出到控制台

      ingress_pipeline->apply(&pkt);
      std::cout << "  --- Pipeline apply() completed ---" << std::endl;
      
      // 注意：apply 之后，pkt 中的 buffer 还是旧的。
      // 只有 PHV 被修改了。如果需要重组数据包，需要获取 Deparser 并执行。
      std::cout << "  ========================================" << std::endl;
      std::cout << "  Pipeline processing completed." << std::endl;
      std::cout << "  ========================================" << std::endl;
  }

    processed_count++;
  }

  std::cout << "\n=== Completed: Processed " << processed_count << " packets ===" << std::endl;

  return 0;
}