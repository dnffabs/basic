# 内存块流敏感实验

实验以 BPA-X 的固定点求解为基线，复用它提取的控制流、寄存器关系和内存分块。在原有块级值域上，求解器按程序点追踪可能到达内存读取的写入。实验采用块级弱更新，保留同一块中的旧候选值。字段偏移、额外的调用上下文和强更新均未引入。

基线规则来自对照实验使用的 BPA-X 快照 `6e78db903934e9ec3650309713a2fe4cc3fc2de3`。所需固定点规则随实验保存，原有规则的许可见 [rules/LICENSE.txt](rules/LICENSE.txt)。本实验入口独立于 bpa-xp 的 M1–M7 命令。

## 分析一个样本

实验输入是 BPA-X 完整分析生成的 `build/facts`，以及可运行的 Soufflé 2.5。当前验证样本为 32 位 x86 ELF。使用独立的 BPA-X 工作目录，按默认的栈和全局分块方式运行其 `run.sh -j 1 -t sample_name`，随后在本仓库执行以下命令。

```bash
python3 experiments/memory_block_flow/run.py \
  /path/to/bpa-x/tests/sample_name/build/facts \
  outputs/memory-block-flow/sample_name \
  --mode compare
```

省略 `--mode compare` 时仅运行流敏感版。对照模式依次运行原版规则、关闭流敏感的实验规则和开启流敏感的实验规则。输入 facts 在临时目录中复用，程序点和边在临时目录中生成。

各模式的输出为对应目录中的 `icall_target.facts`，每行给出调用点地址和候选目标地址。输出根目录的 `summary.json` 给出固定点求解时间、调用点数和候选边数，并在对照模式下记录两种基线的候选边集合是否相同。

## 准确性验证

[六个 C 示例](../../examples/memory_flow_accuracy) 使用 GCC 13.3.0 的 `-m32 -O0 -g -fno-pie -no-pie -fno-stack-protector` 构建。每组分析使用同一份 ELF 的 facts。真值只统计示例设计的函数指针调用点，根据源码确定候选目标，并用 GDB 核对实际跳转。

| 示例 | 原版误报 | 开启流敏感后误报 |
| --- | ---: | ---: |
| `global_order` | 2 | 1 |
| `branch_split` | 2 | 0 |
| `branch_join` | 0 | 0 |
| `loop_carried` | 0 | 0 |
| `cross_function` | 2 | 1 |
| `stack_order` | 2 | 1 |

两种模式均覆盖 10 个调用点的 12 条真值边。按候选边汇总，Precision 从 60% 提高到 80%，Recall 保持 100%。在另一份 `bzip2_32_O0` 对照中，两种模式均输出同样的 40 条候选边。流敏感版在实验服务器单线程求解用时 10 分 27.31 秒，复用了已生成的 facts。
