# bpa-xp 阶段索引

bpa-xp 从一份 ELF 生成静态调用候选和调用图。安装、测试和完整运行方式见 [项目 README](../README.md)。

| 阶段 | 主要输入 | 功能 | 产物入口 |
| --- | --- | --- | --- |
| [M1 ELF 加载](M1.md) | ELF | 提取架构、符号、链接和地址映射信息 | `m1/binary.json` |
| [M2 初始控制流](M2.md) | ELF、M1 | 恢复函数、基本块、指令和控制流边 | `m2/functions.json`、`m2/cfg.json` |
| [M3 VEX facts](M3.md) | ELF、M1、M2 | 按基本块记录表达式、读写、条件和控制转移 | `m3/manifest.json` |
| [M4 内存分块](M4.md) | ELF、M1–M3 | 划分栈、全局和堆内存块，识别已知访问归属 | `m4/manifest.json` |
| [M5 寄存器定义与使用](M5.md) | ELF、M1、M3 | 建立寄存器定义链，配对调用与返回 | `m5/manifest.json` |
| [M6 指针与内存传播](M6.md) | ELF、M1–M5 | 计算指针候选值和内存读取来源 | `m6/manifest.json` |
| [M7 间接调用解析](M7.md) | ELF、M1–M4，迭代调用 M5 和 M6 | 累积调用边，求解到调用图稳定 | `m7/manifest.json` |

## 产物如何传递

M1、M2 通过 JSON 保存二进制身份和控制流信息。M3–M6 使用可校验的 facts 和清单。M7 保留最终一轮的 M5、M6 产物，并发布普通调用、尾调用及返回关系。运行 `--stage m7` 时，M3 和 M4 产物可跨轮复用。

位置标识采用 ELF VA。VEX 原始常量和 CLE 重定位字节保留各自的值，涉及主 ELF 地址时按来源转换。`manifest.json` 记录输入和产物的哈希，便于复用并核对阶段结果。[地址约定](M3_DECISIONS.md)

## 补充记录

- [M3 技术决策](M3_DECISIONS.md)
- [M4 分块评估与优化记录](M4_BOUNDARY_OPTIMIZATION.md)
- [M5 寄存器与 BinPointer 调研](M5_RESEARCH.md)
- [M3 小程序与 facts 示例](../examples/README.md)
