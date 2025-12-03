# BMV2 Parser Makefile

CXX = g++
CC = gcc
# Try to find jsoncpp (optional)
# First try system jsoncpp, then try third_party
JSONCPP_INC = -I../behavioral-model/third_party/jsoncpp/include
# Check if jsoncpp library exists in system
ifneq ($(wildcard /usr/lib/x86_64-linux-gnu/libjsoncpp.so*),)
  JSONCPP_LIB = /usr/lib/x86_64-linux-gnu/libjsoncpp.so.1.7.4
else ifneq ($(wildcard ../behavioral-model/third_party/jsoncpp/lib/libjsoncpp.*),)
  JSONCPP_LIB = -L../behavioral-model/third_party/jsoncpp/lib -ljsoncpp
else
  JSONCPP_LIB =
endif
CXXFLAGS = -std=c++14 -Wall -Wextra -O2 -fPIC -Iinclude -Iinclude/parser -Iinclude/packet -Iinclude/phv -Iinclude/header -Iinclude/data -Iinclude/expression_and_state -Iinclude/calculate_and_check -Iinclude/utils -Iinclude/error -Iinclude/pipeline -Iinclude/pipeline/lookup -Iinclude/pipeline/action -Iinclude/pipeline/core -Isrc/utils -Isrc/pipeline/bf_lpm_trie -Isrc/pipeline -Isrc/pipeline/lookup -Iexamples $(JSONCPP_INC) -DJSONCPP_FOUND
CFLAGS = -Wall -Wextra -O2 -fPIC -Iinclude -Isrc/pipeline/bf_lpm_trie
DEBUG_FLAGS = -g -DDEBUG
LDFLAGS = -lboost_system -lboost_thread -lpthread -lgmp -lgmpxx -lpcap $(JSONCPP_LIB)

# 构建目录
BUILD_DIR = build
OBJ_DIR = $(BUILD_DIR)/obj

# 源文件 - 适配新的目录结构
PARSER_SOURCES = src/parser/parser.cpp \
                 src/parser/init_parser.cpp \
                 src/parser/parser_act.cpp \
                 src/packet/packet.cpp \
                 src/phv/phv.cpp \
                 src/phv/phv_source.cpp \
                 src/error/parser_error.cpp \
                 src/header/fields.cpp \
                 src/header/headers.cpp \
                 src/expression_and_state/expressions.cpp \
                 src/calculate_and_check/checksums.cpp \
                 src/header/stacks.cpp \
                 src/header/header_unions.cpp \
                 src/expression_and_state/stateful.cpp \
                 src/data/bytecontainer.cpp \
                 src/utils/logger.cpp \
                 src/utils/_assert.cpp \
                 src/calculate_and_check/calculations.cpp

# Pipeline 源文件
PIPELINE_SOURCES = src/pipeline/counters.cpp \
                   src/pipeline/meters.cpp \
                   src/pipeline/ageing.cpp \
                   src/pipeline/match_tables.cpp \
                   src/pipeline/pipeline.cpp \
                   src/pipeline/conditionals.cpp \
                   src/pipeline/control_action.cpp \
                   src/pipeline/tables.cpp \
                   src/pipeline/pipeline_config.cpp \
                   src/pipeline/core/primitives.cpp

# Pipeline lookup 相关源文件
PIPELINE_LOOKUP_SOURCES = src/pipeline/lookup/match_units.cpp \
                          src/pipeline/lookup/match_error_codes.cpp \
                          src/pipeline/lookup/lookup_structures.cpp

# Pipeline action 相关源文件
PIPELINE_ACTION_SOURCES = src/pipeline/action/actions.cpp \
                          src/pipeline/action/action_profile.cpp

# 所有源文件
ALL_SOURCES = $(PARSER_SOURCES) $(PIPELINE_SOURCES) $(PIPELINE_LOOKUP_SOURCES) $(PIPELINE_ACTION_SOURCES)
PARSER_C_SOURCES = src/utils/xxhash.c src/pipeline/bf_lpm_trie/bf_lpm_trie.c
PARSER_OBJECTS = $(patsubst src/%.cpp,$(OBJ_DIR)/%.o,$(ALL_SOURCES)) \
                 $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(PARSER_C_SOURCES))

# 目标文件（放在 build 目录）
STATIC_LIB = $(BUILD_DIR)/libbmv2_parser.a
SHARED_LIB = $(BUILD_DIR)/libbmv2_parser.so
PIPELINE_EXAMPLE_EXE = $(BUILD_DIR)/pipeline_init_example
TEST_PARSER_EXE = $(BUILD_DIR)/test_parser

.PHONY: all clean static shared pipeline_example test_parser install help dirs

# 创建构建目录
dirs:
	@mkdir -p $(BUILD_DIR) $(OBJ_DIR)/parser $(OBJ_DIR)/packet $(OBJ_DIR)/phv $(OBJ_DIR)/error \
	         $(OBJ_DIR)/header $(OBJ_DIR)/expression_and_state $(OBJ_DIR)/calculate_and_check \
	         $(OBJ_DIR)/data $(OBJ_DIR)/utils $(OBJ_DIR)/pipeline $(OBJ_DIR)/pipeline/lookup \
	         $(OBJ_DIR)/pipeline/action $(OBJ_DIR)/pipeline/bf_lpm_trie $(OBJ_DIR)/pipeline/core

all: dirs static shared pipeline_example test_parser

static: $(STATIC_LIB)

shared: $(SHARED_LIB)

pipeline_example: $(PIPELINE_EXAMPLE_EXE)

test_parser: $(TEST_PARSER_EXE)

$(STATIC_LIB): $(PARSER_OBJECTS) | dirs
	ar rcs $@ $^

$(SHARED_LIB): $(PARSER_OBJECTS) | dirs
	$(CXX) -shared -o $@ $^ $(LDFLAGS)

$(PIPELINE_EXAMPLE_EXE): examples/pipeline_init_example.cpp examples/pcap_reader.cpp $(STATIC_LIB) | dirs
	$(CXX) $(CXXFLAGS) -o $@ examples/pipeline_init_example.cpp examples/pcap_reader.cpp -L$(BUILD_DIR) -lbmv2_parser -L/usr/lib/x86_64-linux-gnu -Wl,-rpath,/usr/lib/x86_64-linux-gnu $(LDFLAGS)

$(TEST_PARSER_EXE): examples/test_parser.cpp examples/pcap_reader.cpp examples/verify.cpp $(STATIC_LIB) | dirs
	$(CXX) $(CXXFLAGS) -o $@ $^ -L$(BUILD_DIR) -lbmv2_parser $(LDFLAGS)

$(OBJ_DIR)/%.o: src/%.cpp | dirs
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(OBJ_DIR)/%.o: src/%.c | dirs
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

debug: CXXFLAGS += $(DEBUG_FLAGS)
debug: all

install: $(STATIC_LIB) $(SHARED_LIB)
	mkdir -p /usr/local/lib
	mkdir -p /usr/local/include
	cp $(STATIC_LIB) $(SHARED_LIB) /usr/local/lib/
	cp -r include/* /usr/local/include/

clean:
	rm -rf $(BUILD_DIR)

# 显示帮助信息
help:
	@echo "Available targets:"
	@echo "  all      - Build static library, shared library and example"
	@echo "  static   - Build static library only"
	@echo "  shared   - Build shared library only"
	@echo "  example  - Build example executable"
	@echo "  debug    - Build with debug flags"
	@echo "  install  - Install libraries and headers"
	@echo "  clean    - Remove all build files"
	@echo "  help     - Show this help message"
