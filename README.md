# Windows-Reverse-Learning

> Windows 平台逆向工程学习记录 · 从 PE 结构到脱壳、CrackMe 实战的过程存档

[![Platform](https://img.shields.io/badge/platform-Windows-0078D6)](https://github.com/wqd19990621/Windows-Reverse-Learning)
[![Language](https://img.shields.io/badge/language-C%2FC%2B%2B%20%7C%20Python-649AD2)]()
[![Topics](https://img.shields.io/badge/topics-Reverse%20%7C%20PE%20%7C%20Unpacking-orange)]()

---

## 这是什么

个人逆向学习笔记与代码存档。不追求体系完整，重点是**把每一步操作、每一处关键地址、每一个卡点都记下来**，方便日后复盘。

内容覆盖：

- **PE 文件格式解析**（自己动手写解析器）
- **加壳与脱壳**（ESP 定律、IAT 修复）
- **CrackMe 实战**（混淆代码阅读、算法还原）
- **游戏内存分析**（内存读写与数据定位）

---

## 目录结构

```
Windows-Reverse-Learning/
├── Crackme/                 # CrackMe 题解与分析报告
│   ├── n1/
│   └── n2/                  # Obfuscation of C (7kb) 完整报告
├── Unpacking/               # 脱壳实践：ESP 定律 / IAT 修复
├── PE-Parser/               # PE 文件解析器（C/C++）
└── Game-Memory-Analysis/    # 游戏内存分析
```

| 目录 | 内容定位 | 技术关键词 |
|---|---|---|
| `Crackme/` | 靶场题解，以分析报告为主 | 混淆、反调试、算法还原、flag 提取 |
| `Unpacking/` | 加壳识别与手动脱壳 | UPX、ESP 定律、OEP、Scylla、IAT |
| `PE-Parser/` | 手写 PE 解析器 | DOS/NT 头、节表、导入表、RVA↔FOA |
| `Game-Memory-Analysis/` | 内存扫描与修改实践 | 读写进程内存、指针、偏移定位 |

---

## 学习路线

按推荐顺序排列，每一阶段的产物都对应仓库里的目录：

```
① PE 文件格式      →  PE-Parser/          先搞懂文件长什么样
② 加壳与脱壳       →  Unpacking/          再学会把壳剥掉
③ 混淆代码阅读     →  Crackme/            然后挑战混淆后的逻辑
④ 内存层面操作     →  Game-Memory-Analysis/  最后动手改运行时数据
```

**建议**：PE 结构是地基，跳过它直接看 CrackMe 会寸步难行。

---

## 工具清单

| 用途 | 工具 |
|---|---|
| 静态反汇编 | IDA Pro / Ghidra |
| 动态调试 | x64dbg / OllyDbg |
| 查壳识别 | Detect It Easy (DIE) |
| 脱壳与 IAT 修复 | Scylla |
| PE 查看 | PE-bear / CFF Explorer |
| 脚本辅助 | Python + pefile / capstone |
| 编译 | Visual Studio / CMake |

---

## 已完成的题解

| 编号 | 目标 | 关键技术点 | 报告 |
|---|---|---|---|
| n1 | — | — | `Crackme/n1/` |
| n2 | Obfuscation of C (7kb) · DosX | obfus.h 混淆、改版 UPX 壳、ESP 定律脱壳、不透明谓词穿透 | [`Crackme/n2/`](./Crackme/n2/) |

### n2 摘要

- **OEP**：`0x40297C`（CRT 启动例程）
- **main**：`0x40248F`
- **IAT 范围**：`0x40321C` ~ `0x4032AC`
- **校验逻辑**：长度 11 + `strncmp` 前 5 字节 + 7 处定长字节比较
- **flag 骨架**：`<Str2[0..4]>` + `a(#3_}`

> 完整过程见 `Crackme/n2/01-Obfuscation of C (7kb).md`

---

## 关于样本文件

本仓库**只提交分析笔记、脚本与报告**，不存放带壳样本、dump 出来的可执行文件、IDA 数据库（`.idb` / `.i64`）。

若需复现实验，请自行从合法渠道获取样本，并核对报告中记录的哈希值。

---

## 声明

本项目仅用于**逆向工程技术的学习与研究**，所有分析对象均为公开的教学用靶场程序（如 crackmes.one 的练习样本）。

请勿将相关技术用于任何非法用途。

---

## 进度

- [x] PE 解析器基础实现
- [x] ESP 定律脱壳实践
- [x] obfus.h 混淆代码分析
- [ ] 虚拟机保护（VMProtect）研究
- [ ] 更多 CrackMe 题解
