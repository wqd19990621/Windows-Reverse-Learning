# 02 - Obfuscation of C（7 KB，DosX / obfus.h + 改版 UPX）逆向分析报告

> **分析日期**：2026-12-31
> **分析工具**：x64dbg、Scylla、Detect It Easy、IDA Pro（Hex-Rays）
> **样本来源**：crackmes.one — "Obfuscation of C (7 kb crackme)" by DosX
> **样本环境**：Windows x86 / TinyCC 编译 / MSVC CRT
> **难度自评**：★★★☆☆（混淆 + 加壳，但校验逻辑本身简单）
> **耗时**：约 3 小时（含脱壳与混淆识别）

---

## 1. 样本概述

| 项目 | 内容 |
|---|---|
| 样本名称 | obfh-crackme.exe |
| 文件大小 | 7.00 KB（加壳态） |
| 架构 | x86（PE32，I386，控制台） |
| 编译器 | TinyCC（obfus.h 官方指定工具链） |
| 加壳 | **UPX（modified / UPX-Patcher）** |
| 混淆 | **obfus.h（DosX 开源 C 混淆器）** |
| 保护 | 控制流混淆、调用混淆、字符串隐藏、IAT 清空、假签名、可选虚拟化 |
| 反调试 | obfus.h 声明支持；样本中未发现有效调用（见 §8） |
| 程序类型 | 命令行 CrackMe（输入验证） |
| 目标 | 找出正确输入的文本口令 |

**一句话描述**：程序被 obfus.h 混淆并由改版 UPX 加壳，校验逻辑本身只是一条定长口令的逐字节比较，但被大量不透明谓词与虚假控制流包裹。

---

## 2. 分析目标

- [x] 脱壳（ESP 定律定位 OEP + Scylla 修复 IAT）
- [x] 定位 main 函数
- [x] 穿透混淆识别真实校验逻辑
- [x] 还原口令完整格式
- [x] 识别反调试与混淆器的真实/虚假成分
- [ ] 编写去混淆脚本（批量清除不透明谓词）
- [ ] 完整虚拟化层分析

---

## 3. 静态信息

### 3.1 DIE 扫描结果

| DIE 提示 | 真实含义 |
|---|---|
| `Packer: UPX [modified]` | 改版 UPX 加壳（UPX-Patcher） |
| `Section #0 (.dosx) has RWX + IAT directory empty` | 混淆器自定义段；**导入表被清空**，API 运行时动态解析 |
| `Heur: Custom DOS + EntryPoint + Pushal at EP` | 典型 UPX 壳入口特征 |
| `Section #1 (.fish...)` | 混淆器自定义段名 |
| `Protection: Eutron / SmartKey / HASP / Rainbow / WIBU dongle reference` | **假签名**，混淆器故意插入迷惑逆向者 |

### 3.2 字符串

| 地址 | 内容 | 用途 |
|---|---|---|
| `0x40xxxx` | `"By DosX, obfuscated with https://github..."` 即 `aByDosxObfuscat` | **混淆器签名**（硬编码垃圾调用的参数） |
| `Str2` | 5 字节口令前缀 | `strncmp(buf, Str2, 5)` 的前缀基准 |
| 各类 CRT 字符串 | `fgets` 相关、格式串 | 输入读取 |

> 字符串大多被 obfus.h 的"运行时字符串构造"保护，静态 Strings 窗口可见度低。

### 3.3 导入函数

**导入表为空**（IAT directory empty）。`IsDebuggerPresent`、`fgets`、`strncmp` 等均不在导入表中，由壳在运行时通过 `LoadLibraryA` / `GetProcAddress` 动态解析后填入 IAT。

---

## 4. 脱壳过程

### 4.1 ESP 定律定位 OEP

壳入口 `0x0041F5C0`：

```asm
0041F5C0  60              pushad              ; 保存全部寄存器 ← 下 ESP 硬件断点
```

- `pushad` 执行后 ESP = `0019FF54`
- 对 `0019FF54` 下 **硬件访问断点（DWORD）**
- F9 运行，命中于：

```asm
0041F738  61              popad               ; 恢复寄存器，ESP 回到 pushad 前
0041F739  8D4424 80       lea eax,[esp-80]
0041F73D  6A 00           push 0
0041F73F  39C4            cmp esp,eax
0041F741  75 FA           jne 0041F73D        ; 栈对齐循环
0041F743  83EC 80         sub esp,FFFFFF80    ; 恢复栈顶
0041F746  E9 3132FEFF     jmp 0040297C        ; ← 跳向 OEP
```

### 4.2 OEP 确认

```
OEP = 0x0040297C
```

```asm
0040297C  55              push ebp
0040297D  89E5            mov ebp,esp
0040297F  81EC 24000000   sub esp,24
00402985  90              nop
00402986  8D45 E8         lea eax,[ebp-18]
00402989  50              push eax
...
004029A8  B8 00000300     mov eax,30000
004029B4  E8 3F020000     call <JMP.&_controlfp>
```

特征吻合 `_mainCRTStartup`（TinyCC/MSVC CRT 启动例程）：`push ebp` + `sub esp,24h` + 调用 `_controlfp` / `__set_app_type`。

### 4.3 IAT 重建

通过 `<JMP.&__set_app_type>` 跳转表定位 IAT：

```asm
00402BF0  FF25 6C324000   jmp dword ptr ds:[<&__set_app_type>]
```

IAT 数据区间：**`0x0040321C` ~ `0x004032AC`**（连续函数指针表）。

### 4.4 Scylla Dump

| 项目 | 值 |
|---|---|
| OEP VA | `0x0040297C` |
| IAT VA | `0x0040321C` |
| IAT Size | `0x90`（321C→32AC） |
| 操作 | Dump → Fix Dump → 得到可运行脱壳文件 |

---

## 5. main 定位

脱壳后在 CRT 启动流程中定位 main 调用点：

```asm
004029EA  8B05 74324000   mov eax,dword ptr ds:[<&__argc>]
004029F0  8B0D 78324000   mov ecx,dword ptr ds:[<&__argv>]
004029F6  8B15 7C324000   mov edx,dword ptr ds:[<_environ>]
004029FC  8945 DC         mov [ebp-24],eax
004029FF  8B02            mov eax,[edx]
00402A01  50              push eax
00402A02  8B01            mov eax,[ecx]
00402A04  50              push eax
00402A05  8B45 DC         mov eax,[ebp-24]
00402A08  8B00            mov eax,[eax]
00402A0A  50              push eax
00402A0B  E8 7FFAFFFF     call 0040248F        ; ← main
```

**main = `0x0040248F`**（`0x402A10 - 0x581 = 0x40248F`，E8 rel32 相对偏移验证一致）。

相关函数：
- `main`：`0x0040248F`
- `jmp1`：`0x00402499`
- `jmp2`：`0x004024A2`（混淆分发后的主逻辑体）

---

## 6. 混淆手法识别

### 6.1 不透明谓词（Opaque Predicate）

**类型 A：超范围常量比较**（恒假分支）

```asm
mov  eax,305h
movzx ecx,byte_409055   ; 1 字节，范围 0~255
cmp  eax,ecx
jbe  loc_4025D7         ; 305 <= 255 永远不成立 → 死分支
```

对应伪代码：`if ((unsigned int)byte_409055 >= 0x305) goto LABEL_7;`

**类型 B：同值自比较**（恒真分支）

```asm
movzx eax,byte_409055
mov   ecx,eax
sar   ecx,1Fh           ; 符号位铺满
mov   edx,ecx
cmp   edx,ecx           ; 自身比较
jz    loc_40253xx       ; 必跳
```

**类型 C：魔数阈值链**

```c
if (byte_40905D <= byte_409058) goto LABEL_7;
if (loc_40912F() == 0) goto LABEL_7;
if (loc_4091A2(107, v6 > v5+82) == 0 || byte_40905A == 0) { ... }
```

### 6.2 虚假调用 / 垃圾指令

```c
v2 = MEMORY[0xBAB48E]();              ; 固定地址调用
*(_BYTE *)(v2 + 240) += a1;           ; 无意义写
sub_40905F(v2 < byte_409055);         ; 传布尔垃圾
loc_401D94(438, "By DosX, obfuscated...");  ; 签名调用
```

64 位乘法链（`530105371 * v3`、`HIDWORD(v5)`）用于制造虚假数据流。

### 6.3 调用混淆

所有真实 API 调用被包装成间接跳转：

```c
((int (__cdecl *)(_DWORD))loc_40179D)(*(_DWORD *)(a2-32))   // 实为 strlen
((int (__cdecl *)(_DWORD))loc_401040+4)(32)                 // 实为 malloc
((int (*)(void))loc_40912F)()                               // 不透明谓词
```

### 6.4 栈帧破坏（SP-Analysis 破坏）

函数序言被混淆，导致 IDA 误判为：

```c
void __usercall jmp2(char a1@<bh>, int a2@<ebp>)
```

实际 `a2` 就是 `EBP`（帧指针），`a2-N` 全是局部变量。

---

## 7. 关键校验逻辑

穿透混淆后，真实校验极其简洁：

```c
*(_DWORD *)(a2-28) = 32;
*(_DWORD *)(a2-32) = malloc(32);
fgets(buf, 32, stdin);
buf[strlen(buf) - 1] = 0;                    // 去换行

if (byte_409055 < 0xC9 && loc_40912F() < 0x2A6) {
    v7 = strlen(buf) == 11
      && strncmp(buf, Str2, 5) == 0
      && buf[10] == 125   // '}'
      && buf[11] == 0     // '\0'
      && buf[5]  == 97    // 'a'
      && buf[9]  == 95    // '_'
      && buf[7]  == 35    // '#'
      && buf[6]  == 40    // '('
      && buf[8]  == 51    // '3';
    loc_4091A2(991664, v7);
}
JUMPOUT(0x4027B8);
```

### 逐字节还原

| 下标 | 值 | 字符 |
|---|---|---|
| 0~4 | — | `Str2[0..4]`（待读取） |
| 5 | 97 | `a` |
| 6 | 40 | `(` |
| 7 | 35 | `#` |
| 8 | 51 | `3` |
| 9 | 95 | `_` |
| 10 | 125 | `}` |
| 11 | 0 | `\0` |

**自洽性**：`strlen == 11` ⇒ 有效字符下标 0~10 共 11 个；`buf[11] == 0` 为终止符。两者吻合，推导无偏差。

### 流程图

```mermaid
flowchart TD
    A([main 0x40248F]) --> B[混淆分发 jmp1/jmp2]
    B --> C[不透明谓词链\n恒真/恒假分支]
    C --> D[fgets 读取输入 32字节]
    D --> E[去换行符]
    E --> F{len==11 &&\nstrncmp(buf,Str2,5)==0 ?}
    F -- 否 --> Z[JUMPOUT 0x4027B8]
    F -- 是 --> G{buf[5..10] ==\na(#3_} ?}
    G -- 否 --> Z
    G -- 是 --> H[loc_4091A2 分发\n成功分支]
    H --> Z
    Z --> Y([结束])
```

---

## 8. 反调试分析

### 8.1 结论

obfus.h 官方声明支持 anti-debugging，但**本样本中未发现有效反调试调用**：

| 检查项 | 结果 |
|---|---|
| IAT 中 `IsDebuggerPresent` | **不存在**（IAT 被清空） |
| 函数列表中 `IsDebuggerPresent` | 可见，但为混淆器**假签名**或动态解析残留 |
| `X` 交叉引用真实 `call` + 判定跳转 | **未发现** |
| `fs:[0x30]` / PEB 手写检测 | 未发现 |
| 时间差检测（`rdtsc` / `GetTickCount`） | `loc_40912F` 疑似，但返回值用于魔数阈值比较，属不透明谓词 |

### 8.2 判定依据

`loc_40912F` 被三次调用，返回值参与 `< 0x2A6`、`< 0x441A59` 等比较。这类魔数阈值是**不透明谓词**的典型形态：返回值在给定输入下恒定，分支方向固定，与调试状态无关。

### 8.3 若需动态调试的应对

- ScyllaHide（Profile: Max / VMProtect）
- 对 `IsDebuggerPresent` 下断后改 `EAX=0`
- 静态 patch 掉判定跳转
- 改用软件断点（规避硬件断点检测）

> 本例全程**静态分析**即可，无需过反调试。

---

## 9. 正确输入

```
flag = Str2[0..4] + "a(#3_}"
```

若 `Str2` 为 `flag{`（此类题最常见设定）：

```
flag{a(#3_}
```

> `a(#3_` 按 leet 可读作 `ache_`，属作者有意设计的半可读样式，佐证该硬编码非随机垃圾数据。

---

## 10. 踩坑与心得

1. **混淆器签名字符串是线索也是陷阱**：`aByDosxObfuscat` 直接暴露了保护方案（obfus.h），省去大量猜测。
2. **不透明谓词的识别口诀**：比较双方一个是超范围常量、或刚赋值就自比较 ⇒ 恒定跳转，当空气跳过。
3. **IAT 为空不等于没有 API 调用**：壳清空导入表，API 改为运行时动态解析，函数列表的名字可信度低于导入表。
4. **`byte_xxx >= 0x305` 这类伪代码别硬读**：`byte` 最大 255，`0x305 = 773`，恒假；但要先 `Tab` 看汇编确认真实宽度（可能实际是 dword，类型被标错）。
5. **DIE 的 dongle 检测多为假签名**：Eutron/SmartKey/HASP 等一堆加密狗特征同时出现，基本可判定为混淆器故意插入的迷惑信息。
6. **ESP 定律对改版 UPX 仍有效**：`pushad` → ESP 硬件断点 → `popad` 一路命中，壳的 OEP 跳转（`jmp 0x40297C`）清晰可辨。
7. **IDA `__usercall` 是栈帧破坏的信号**：序言被混淆导致参数识别错误，用 `Y` 改签名为 `__cdecl` 后重反编译，可读性大幅提升。
8. **静态路径可完全绕过运行时保护**：反调试与壳都是为动态调试准备的机关，纯静态读逻辑一次都不会触发。

---

## 11. 后续可练

- [ ] 用 IDA Python 批量识别并 patch 不透明谓词（`sar reg,0x1F` + 自比较模板）
- [ ] 跟进 `loc_4091A2` / `loc_40912F` / `loc_40906C`，确认是恒等函数还是含真实逻辑
- [ ] 尝试脱掉 obfus.h 的虚拟化层（若存在）
- [ ] 手动修复改版 UPX 的 IAT（对比原版 UPX 结构差异）
- [ ] 编写去混淆脚本，把图形视图"捋直"成线性流程
- [ ] 对比 obfus.h 不同编译种子的输出，练习多态识别

---

## 附录 A：环境信息

- OS：Windows 10 x64
- 调试器：x64dbg（Scylla 插件）
- 反汇编 / 反编译：IDA Pro + Hex-Rays
- 查壳：Detect It Easy v3.21
- 混淆器：obfus.h（DosX，开源，TinyCC）
- 加壳：UPX（modified / UPX-Patcher）

## 附录 B：关键地址速查

| 地址 | 含义 |
|---|---|
| `0x0041F5C0` | 壳入口（pushad） |
| `0x0041F738` | popad（ESP 定律命中点） |
| `0x0041F746` | jmp → OEP |
| `0x0040297C` | **OEP**（CRT 启动） |
| `0x00402A0B` | call main（E8 7FFAFFFF） |
| `0x0040248F` | **main** |
| `0x00402499` | jmp1 |
| `0x004024A2` | jmp2（混淆主逻辑） |
| `0x0040321C` ~ `0x004032AC` | IAT 区间 |
| `0x00409055` | 混淆用全局标志（被误标为 byte） |
| `0x0041E048` | IsDebuggerPresent（导入表项，未有效调用） |

## 附录 C：仓库说明

本报告仅存放**逆向分析报告**，不包含任何样本二进制、商业软件代码或第三方题目文件。

分析样本来源于 crackmes.one 公开 CrackMe，仅用于学习交流。

---

*本报告仅用于学习交流，不含任何商业软件代码或第三方受版权保护的样本。*
