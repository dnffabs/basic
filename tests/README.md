# 测试与参考对照

## 构建固定样本

在仓库根目录使用本地 GCC 编译固定样本。32 位构建需要 multilib 和 32 位 C 库开发文件。可通过 `CC` 或 `--cc` 指定 GCC。

```bash
bash tests/fixtures/build.sh
```

固定样本来自同一份 [test.c](fixtures/sources/test.c)。编译脚本写入 `tests/fixtures/binaries/test_64`、`tests/fixtures/binaries/test_32` 和 `tests/fixtures/manifest.json`。清单保存 GCC 版本、实际命令、源码和二进制哈希及程序预期输出。重新构建会刷新这些本地产物。[编译脚本](fixtures/build.py)

| 样本 | 编译选项 |
| --- | --- |
| `test_64` | `-m64 -g -O0 -mno-avx -mno-sse -fno-pie -fno-stack-protector -no-pie` |
| `test_32` | `-m32 -march=i386 -g -O0 -mno-avx -mno-sse -fno-pie -fno-stack-protector -no-pie` |

两个样本均含调试信息和符号表，运行返回 0，输出为 `bpa-test: 13 5 8 9`。仓库保存源码、构建脚本和回归测试，本地二进制及各阶段产物由 `.gitignore` 管理。

## 运行自动测试

```bash
PYTHONPATH=src uv run --locked python -m unittest discover -s tests -v
```

日常测试读取已有固定样本。PIE、指针覆盖和间接调用回归会在临时目录编译所需的输入。

| 测试 | 覆盖范围 |
| --- | --- |
| [test_loader.py](test_loader.py)、[test_loader_extended.py](test_loader_extended.py) | ELF 身份、重定位及内存读取 |
| [test_cfg.py](test_cfg.py) | 函数、基本块、初始边及阶段复用 |
| [test_vex.py](test_vex.py) | VEX 关系、位宽、条件、复用和 PIE 地址语义 |
| [test_memory.py](test_memory.py) | 栈、全局、堆分块及访问归属 |
| [test_points_to.py](test_points_to.py) | M5 定义链及 M6 内存覆盖、分支合并、块内偏移、调用上下文和初始指针值 |
| [test_calls.py](test_calls.py) | 32/64 位 PIE 的多轮发现和尾调用返回继承 |

M7 用 [回调 C 程序](fixtures/sources/m7_callbacks.c) 和 [尾调用汇编程序](fixtures/sources/m7_tail.S) 验证已知目标。测试同时检查程序的实际返回值和 M7 最终结果。[M7 复现命令](../docs/M7.md)

## 使用外部 bzip2 样本

如果已有公共 bzip2 二进制库，可以把其目录链接到固定样本目录。期望布局为 `bzip2/x86/` 和 `bzip2/x64/`，编译方式和构建标识由外部样本库管理。

```bash
ln -s /path/to/bzip2 tests/fixtures/binaries/bzip2
```

M1 对照脚本默认随机选择一个 bzip2，也可用 `--binary` 固定样本。运行前先建立以上软链接。

```bash
PYTHONPATH=src uv run --locked python tests/compare_m1_bpax.py
PYTHONPATH=src uv run --locked python tests/compare_m1_bpax.py \
  --binary tests/fixtures/binaries/bzip2/x86/bzip2_32_O1
```

## 与 BPA-X 对照

对照脚本另需 BPA-X 源码和参考 Python 环境。可用 `--bpax-root`、`--reference-python` 指定本地路径，具体选项可通过各脚本的 `--help` 查看。M2 还支持 `--facts-dir` 复用参考产物。脚本将逐项差异写入 `comparison.json`。

| 脚本 | 对照范围与复现说明 |
| --- | --- |
| [compare_m1_bpax.py](compare_m1_bpax.py) | ELF 加载、区域和初始数据。[M1 验证](../docs/M1.md) |
| [compare_m2_bpax.py](compare_m2_bpax.py) | 函数范围、基本块和控制流边。[M2 验证](../docs/M2.md) |
| [compare_m3_bpax.py](compare_m3_bpax.py) | 消除表达式和语句 ID 差异后的 VEX 派生关系。[M3 验证](../docs/M3.md) |
| [compare_m4_bpax.py](compare_m4_bpax.py) | 栈、全局和堆的分块边界及关联事实。[M4 验证](../docs/M4.md) |

DWARF 边界评估及样本统计见 [M4 边界优化记录](../docs/M4_BOUNDARY_OPTIMIZATION.md)。
