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

//! @file pipeline_init_example.cpp
//! Example demonstrating how to use PipelineConfig to initialize a pipeline from JSON

#include <iostream>
#include <memory>
#include <string>

#include "pipeline_config.h"
#include "phv.h"
#include "lookup/lookup_structures.h"

using namespace bm;

int main(int argc, char *argv[]) {
  if (argc < 2) {
    std::cerr << "Usage: " << argv[0] << " <json_config_file>" << std::endl;
    return 1;
  }

  std::string json_path = argv[1];

  std::cout << "=== Pipeline Initialization Example ===" << std::endl;
  std::cout << "Loading configuration from: " << json_path << std::endl;

  // Create PHV factory
  PHVFactory phv_factory;

  // Create pipeline configuration
  PipelineConfig pipeline_config(phv_factory);

  // Create lookup structure factory (using default factory)
  LookupStructureFactory lookup_factory;

  // Initialize from JSON file
  std::cout << "\nInitializing pipeline from JSON..." << std::endl;
  int status = pipeline_config.init_from_json(json_path, &lookup_factory);

  if (status != 0) {
    std::cerr << "Error: Failed to initialize pipeline (status=" << status << ")" << std::endl;
    return 1;
  }

  std::cout << "✓ Pipeline initialization successful!" << std::endl;

  // Try to retrieve a pipeline (if one exists in the JSON)
  // Note: The actual pipeline name depends on your JSON configuration
  std::cout << "\nTrying to retrieve pipeline 'ingress'..." << std::endl;
  Pipeline *ingress_pipeline = pipeline_config.get_pipeline("ingress");
  
  if (ingress_pipeline) {
    std::cout << "✓ Found ingress pipeline: " << ingress_pipeline->get_name() 
              << " (ID: " << ingress_pipeline->get_id() << ")" << std::endl;
  } else {
    std::cout << "  Pipeline 'ingress' not found in configuration" << std::endl;
  }

  // Try to retrieve another pipeline
  std::cout << "\nTrying to retrieve pipeline 'egress'..." << std::endl;
  Pipeline *egress_pipeline = pipeline_config.get_pipeline("egress");
  
  if (egress_pipeline) {
    std::cout << "✓ Found egress pipeline: " << egress_pipeline->get_name() 
              << " (ID: " << egress_pipeline->get_id() << ")" << std::endl;
  } else {
    std::cout << "  Pipeline 'egress' not found in configuration" << std::endl;
  }

  std::cout << "\n=== Example completed successfully ===" << std::endl;

  return 0;
}

