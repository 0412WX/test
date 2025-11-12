# Pipeline Initialization Guide

本文档介绍如何使用 `PipelineConfig` 类从 JSON 文件初始化 P4 pipeline。

## 概述

`PipelineConfig` 类提供了一个简化的接口，用于从 JSON 配置文件加载和初始化 P4 pipeline，无需完整的 `P4Objects` 基础设施。

## 主要特性

- 从 JSON 文件或输入流读取 pipeline 配置
- 初始化 actions, tables, conditionals, 和 control actions
- 管理 pipeline 组件及其依赖关系
- 支持核心 action primitives

## 使用方法

### 1. 基本用法

```cpp
#include "pipeline_config.h"
#include "phv.h"
#include "lookup/lookup_structures.h"

using namespace bm;

// 创建 PHV factory
PHVFactory phv_factory;

// 创建 pipeline 配置对象
PipelineConfig pipeline_config(phv_factory);

// 创建 lookup structure factory
LookupStructureFactory lookup_factory;

// 从 JSON 文件初始化
int status = pipeline_config.init_from_json("config.json", &lookup_factory);
if (status != 0) {
    std::cerr << "Failed to initialize pipeline" << std::endl;
    return 1;
}
```

### 2. 获取 Pipeline 对象

```cpp
// 按名称获取 pipeline
Pipeline *ingress = pipeline_config.get_pipeline("ingress");
if (ingress) {
    // 使用 pipeline 处理数据包
    ingress->apply(packet);
}
```

### 3. 获取其他组件

```cpp
// 获取 action
ActionFn *action = pipeline_config.get_action_by_id(action_id);

// 获取 match-action table
MatchActionTable *table = pipeline_config.get_match_action_table("ipv4_lpm");

// 获取 conditional
Conditional *cond = pipeline_config.get_conditional("check_ipv4");

// 获取 control flow node
ControlFlowNode *node = pipeline_config.get_control_node("node_name");
```

### 4. 重置状态

```cpp
// 重置所有 pipeline 状态
pipeline_config.reset_state();
```

## 示例程序

项目包含一个示例程序 `pipeline_init_example`，演示如何使用 `PipelineConfig`：

```bash
./build/pipeline_init_example <json_config_file>
```

示例程序将：
1. 从指定的 JSON 文件加载配置
2. 初始化 pipeline
3. 尝试获取常见的 pipeline（ingress/egress）
4. 显示初始化结果

## JSON 配置格式

JSON 配置文件应遵循 BMv2 JSON 格式规范，包含以下主要部分：

```json
{
  "version": "2.0",
  "program": "program_name",
  "actions": [ ... ],
  "pipelines": [
    {
      "name": "ingress",
      "id": 0,
      "init_table": "first_table",
      "tables": [ ... ],
      "conditionals": [ ... ],
      "action_calls": [ ... ]
    }
  ]
}
```

## 文件组织

Pipeline 相关文件按功能组织在不同的子目录中：

```
SwitchLab/
├── include/pipeline/
│   ├── pipeline_config.h      # PipelineConfig 类定义
│   ├── pipeline.h             # Pipeline 类
│   ├── tables.h               # Match-action tables
│   ├── conditionals.h         # Conditional 节点
│   ├── control_action.h       # Control action 节点
│   ├── lookup/                # Lookup 相关（match units, lookup structures）
│   ├── action/                # Action 相关（actions, action profiles）
│   └── core/                  # 核心 primitives
└── src/pipeline/
    ├── pipeline_config.cpp    # PipelineConfig 实现
    ├── pipeline.cpp
    ├── match_tables.cpp
    ├── conditionals.cpp
    ├── control_action.cpp
    ├── tables.cpp
    ├── lookup/                # Lookup 实现
    ├── action/                # Action 实现
    ├── core/                  # 核心 primitives 实现
    └── bf_lpm_trie/           # LPM trie 数据结构
```

## 核心 Primitives

项目包含以下核心 action primitives：

- `assign` - 数据赋值
- `assign_VL` - 可变长度字段赋值
- `assign_header` - Header 赋值
- `assign_union` - Header union 赋值
- `assign_header_stack` - Header stack 赋值
- `assign_union_stack` - Header union stack 赋值
- `push` - Stack push 操作
- `pop` - Stack pop 操作
- `assert_` - 断言
- `assume_` - 假设
- `exit_` - 退出处理
- `log_msg` - 日志消息

## 注意事项

1. **表达式构建**: 当前版本的 `build_expression()` 是一个占位符实现，如需完整的表达式解析功能，需要进一步实现。

2. **Action 参数**: Action 参数的完整解析尚未实现，如需使用带参数的 actions，需要扩展 `init_actions()` 方法。

3. **Primitives 注册**: 确保所有需要的 primitives 已通过 `REGISTER_PRIMITIVE` 宏注册。

4. **依赖项**: 编译需要以下库：
   - Boost (system, thread)
   - GMP
   - JsonCpp
   - pthread

## 编译

```bash
# 编译所有内容（包括库和示例）
make all

# 仅编译静态库
make static

# 仅编译共享库
make shared

# 仅编译 pipeline 示例
make pipeline_example

# 清理构建文件
make clean
```

## API 参考

### PipelineConfig 类

#### 构造函数
```cpp
explicit PipelineConfig(PHVFactory &phv_factory);
```

#### 主要方法
```cpp
// 初始化方法
int init_from_json(const std::string &json_path,
                   LookupStructureFactory *lookup_factory = nullptr);
int init_from_stream(std::istream *is,
                     LookupStructureFactory *lookup_factory = nullptr);

// 获取方法
Pipeline *get_pipeline(const std::string &name) const;
ActionFn *get_action_by_id(p4object_id_t id) const;
ActionFn *get_action(const std::string &table_name,
                     const std::string &action_name) const;
MatchActionTable *get_match_action_table(const std::string &name) const;
Conditional *get_conditional(const std::string &name) const;
ControlFlowNode *get_control_node(const std::string &name) const;

// 工具方法
void reset_state();
PHVFactory &get_phv_factory();
```

## 许可证

Copyright 2013-present Barefoot Networks, Inc.

Licensed under the Apache License, Version 2.0

