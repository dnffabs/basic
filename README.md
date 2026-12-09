# bpa-xp

bpa-xp 对 x86 和 x86-64 ELF 执行基于内存块的静态指针分析，输出间接调用的候选目标和调用图。整个流程包含 ELF 加载、控制流恢复、VEX 指令提取、内存分块、寄存器定义追踪、指针传播和调用图迭代七个阶段。

## 安装

准备以下工具。构建和执行完整测试集的环境为 x86-64 Linux，并支持运行 32 位 ELF。

- Python 3.10 或更高版本，以及 `uv`。[uv 安装说明](https://docs.astral.sh/uv/getting-started/installation/)
- 带 64 位数值支持的 Soufflé，用于 M4–M7。本项目已用 Soufflé 2.5 验证。[Soufflé 安装说明](https://souffle-lang.github.io/install)
- GNU binutils 中的 `objdump`，供 M4 使用。与参考实现对照时还需要 `readelf`。
- 本地 GCC。构建全部测试样本需要 GCC multilib 和 32 位 C 库开发文件。

```bash
git clone https://github.com/dnffabs/basic.git bpa-xp
cd bpa-xp
uv sync --locked
```

已检出仓库时，在项目根目录执行 `uv sync --locked` 即可。Python 依赖由 `uv.lock` 管理，分析命令从源码运行。Soufflé 默认从 `PATH` 查找，也可通过 `--souffle /path/to/souffle` 指定。

## 测试

首次运行前，在项目根目录构建 32 位和 64 位固定样本，然后运行测试套件。

```bash
bash tests/fixtures/build.sh
PYTHONPATH=src uv run --locked python -m unittest discover -s tests -v
```

日常测试直接复用固定 ELF。M6、M7 的专项测试在临时目录编译小程序，检查内存覆盖、调用上下文、PIE、间接调用多轮解析和尾调用返回。只运行 M7 回归测试时使用以下命令。[测试样本与对照说明](tests/README.md)

```bash
PYTHONPATH=src uv run --locked python -m unittest discover -s tests -p test_calls.py -v
```

## 使用

从 ELF 运行完整分析。可以把固定测试输入替换成自己的 x86 或 x86-64 ELF。

```bash
PYTHONPATH=src uv run --locked python -m bpa \
  tests/fixtures/binaries/test_64 --stage m7 -o outputs/test_64
```

打开 `outputs/test_64/m7/manifest.json`，按 `results_dir` 找到本次结果目录。

| 文件 | 内容 |
| --- | --- |
| `indirect_calls.json` | 间接调用点、候选目标、上下文证据和未知状态 |
| `call_graph.json` | 调用边、尾调用边、返回配对和目标来源 |
| `iterations.json` | 各轮新增的边及收敛记录 |

最终候选集合用于描述静态分析结果。候选不完整或无法确定时，报告保留相应的未知状态。[M7 结果说明](docs/M7.md)

### 单独运行阶段

`--stage` 支持 `m1` 至 `m7`，默认 `m1`。M1 的 `-o` 接收 JSON 文件路径，M2–M7 的 `-o` 接收任务目录。各阶段按需运行上游，也可以复用与当前 ELF 匹配的已有产物。

```bash
PYTHONPATH=src uv run --locked python -m bpa \
  tests/fixtures/binaries/test_64 --stage m5 \
  --m3 outputs/test_64/m3 -o outputs/test_64
```

M6 支持通过 `--m3`、`--m4`、`--m5` 复用三个上游目录。M7 支持复用 M3 和 M4，并在各轮重算 M5 和 M6。[阶段依赖与产物导航](docs/STAGES.md)

## 内存块流敏感实验

独立实验以同一份 BPA-X facts 对照块级汇总和流敏感弱更新，提供小程序样例和运行命令。[实验说明](experiments/memory_block_flow/README.md)

## 阶段文档

| 阶段 | 功能 |
| --- | --- |
| [M1](docs/M1.md) | 加载 ELF，提取架构、符号、重定位与内存映射信息 |
| [M2](docs/M2.md) | 恢复函数、基本块和初始控制流图 |
| [M3](docs/M3.md) | 将指令提升为 VEX，导出可追溯的 Datalog facts |
| [M4](docs/M4.md) | 划分栈、全局和堆内存块，记录已知访问归属 |
| [M5](docs/M5.md) | 追踪寄存器的定义与使用，配对调用和返回 |
| [M6](docs/M6.md) | 传播指针值，按程序位置追踪内存读写 |
| [M7](docs/M7.md) | 迭代解析间接调用和尾调用，发布最终调用图 |

分析按程序顺序追踪寄存器和内存，采用一层调用点上下文，并区分同一内存块中的字节偏移。分支汇合处合并可能值。阶段产物中的主 ELF 位置统一使用 ELF VA。[地址和条件表示约定](docs/M3_DECISIONS.md)
