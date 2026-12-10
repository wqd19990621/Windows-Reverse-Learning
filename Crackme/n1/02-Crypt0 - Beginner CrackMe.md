# 02 - 基础 CrackMe（双字符串校验）逆向分析报告

> **分析日期**：2026-12-08
> **分析工具**：Detect It Easy 3.21 / x32dbg
> **样本环境**：Windows x64 系统运行 x86 程序 / MSVC 编译（Debug 特征）
> **难度自评**：★☆☆☆☆（入门）
> **耗时**：约 40 分钟

---

## 1. 样本概述

| 项目 | 内容 |
|---|---|
| 样本名称 | CrackMe.exe |
| 架构 | x86（PE32，i386） |
| 编译器 | Microsoft Visual C/C++ 19.27.29112（VS2019 16.7~16.8） |
| 链接器 | Microsoft Linker 14.27.29112 |
| 保护 | 无壳（`.textbss` RWX 为 Debug 特征 + 启发式误报）、反调试桩为空 |
| 程序类型 | 命令行 CrackMe（std::string 输入验证） |
| 目标 | 找出正确 Username / Password，并完成爆破 |

**一句话描述**：程序要求输入账号和密码，两关 `std::string` 比较全部通过后弹出 `Good Job bro! Keep going :)`，否则清屏打印 `user not registered! :(`。

---

## 2. 分析目标

- [x] 理解程序整体流程
- [x] 定位关键校验点
- [x] 还原校验逻辑
- [ ] 写出注册机（本例为硬编码明文比较，无需注册机）
- [x] 绕过校验（参数劫持爆破）
- [ ] 绕过反调试（本例反调试桩已被 nop，为空桩）

---

## 3. 静态信息

### 3.1 DIE 识别结果

| 项目 | 内容 |
|---|---|
| 文件路径 | `C:\Users\xxx\Desktop\CrackMe.exe` |
| 文件类型 | PE32 / Console / i386 |
| 文件大小 | 93.50 KiB |
| ImageBase | `0x00400000` |
| EntryPoint | `0x0041169F` |
| 子系统 | Windows CUI（命令行） |
| 特征 | `.textbss` 段 RWX + 段偏移异常（Heur Packer 误报）、含绝对路径 PDB |

> DIE 报的 `(Heur) Packer: Generic` 实为 MSVC Debug 模式 `.textbss` 段属性导致，并非真加壳。

### 3.2 字符串

| 地址 | 内容 | 用途推测 |
|---|---|---|
| `0x00362EE8` | `"Nick"` | 硬编码正确账号 |
| `0x00362EF0` | `"4ACE00F"` | 硬编码正确密码 |
| `0x00362EFC` | `"Username:  "` | 第一个输入提示 |
| `0x00362F0C` | `"password: "` | 第二个输入提示 |
| `0x00362F1C` | `L"Done"` | MessageBox 标题（Unicode） |
| `0x00362F28` | `L"Good Job bro! Keep going :)"` | 成功提示（Unicode） |
| `0x00362F6C` | `"cls"` | `system("cls")` 清屏 |
| `0x00362F70` | `"user not registered! :( \n "` | 失败提示 |
| `0x00362F90` | `"pause"` | `system("pause")` |

### 3.3 导入函数

| 地址 | 函数 | 依据 |
|---|---|---|
| `ds:[0036714C]` | `MessageBoxW` | 4 参数压栈 + Wide 字符串，成功分支调用 |
| `ds:[00367248]` | `system` | 单参数 `"cls"` / `"pause"` |
| `ds:[003670A8]` | `std::cin`（`basic_istream`） | 读入 [ebp-78] / [ebp-9C] |
| `ds:[003670AC]` | `std::cout`（`basic_ostream`） | 输出提示串 |

> 地址为本次调试会话的运行时装载基址（`0x00359000`），重启后随 ASLR 变化，偏移不变。

---

## 4. 动态分析

### 4.1 主函数定位

入口 → CRT 启动 → `main`（本次会话显示地址 `0x003594B0`）。

**定位方法**：x32dbg 中「搜索 → 当前模块 → 字符串引用」，双击 `"Username:  "` 直接回溯到引用它的函数即 main。

### 4.2 主函数反汇编（节选）

```asm
003594B0 | 55                 | push ebp
003594B1 | 8BEC               | mov ebp,esp
003594B3 | 6A FF              | push FFFFFFFF                  ; SEH
003594B5 | 68 18F63500        | push crackme.35F618
003594C1 | 81EC 54010000      | sub esp,154                    ; 局部空间
003594CA | 8DBD A0FEFFFF      | lea edi,[ebp-160]
003594D0 | B9 55000000        | mov ecx,55
003594D5 | B8 CCCCCCCC        | mov eax,CCCCCCCC               ; Debug 栈填充
003594DA | F3:AB              | rep stosd
; ---- 构造硬编码串 ----
003594F0 | B9 33903600        | mov ecx,crackme.369033
003594F5 | E8 397FFFFF        | call crackme.351433            ; 某对象初始化
003594FA | 68 E82E3600        | push crackme.362EE8            ; "Nick"
003594FF | 8D4D D0            | lea ecx,[ebp-30]               ; this = &str_Nick
00359502 | E8 677BFFFF        | call crackme.35106E            ; std::string::string("Nick")
0035950E | 68 F02E3600        | push crackme.362EF0            ; "4ACE00F"
00359513 | 8D4D AC            | lea ecx,[ebp-54]               ; this = &str_key
00359516 | E8 537BFFFF        | call crackme.35106E            ; std::string::string("4ACE00F")
0035951F | 8D4D 88            | lea ecx,[ebp-78]               ; &username
00359522 | E8 D37BFFFF        | call crackme.3510FA            ; std::string::string()
0035952B | 8D8D 64FFFFFF      | lea ecx,[ebp-9C]               ; &password
00359531 | E8 C47BFFFF        | call crackme.3510FA
; ---- 第一关 ----
0035953A | 68 FC2E3600        | push crackme.362EFC            ; "Username:  "
00359545 | E8 0D7EFFFF        | call crackme.351357            ; cout <<
0035954D | 8D45 88            | lea eax,[ebp-78]
00359551 | 8B0D A8703600      | mov ecx,[<std::cin>]
00359558 | E8 8E7BFFFF        | call crackme.3510EB            ; cin >> username
00359560 | 8D45 D0            | lea eax,[ebp-30]               ; "Nick"
00359563 | 50                 | push eax
00359564 | 8D4D 88            | lea ecx,[ebp-78]               ; 用户输入  ← 劫持点1
00359567 | 51                 | push ecx
00359568 | E8 527FFFFF        | call crackme.3514BF            ; operator==
00359570 | 0FB6D0             | movzx edx,al
00359573 | 85D2               | test edx,edx
00359575 | 74 62              | je crackme.3595D9              ; 不等 → 失败
; ---- 第二关 ----
00359577 | 68 0C2F3600        | push crackme.362F0C            ; "password: "
00359582 | E8 D07DFFFF        | call crackme.351357            ; cout <<
0035958A | 8D85 64FFFFFF      | lea eax,[ebp-9C]
00359591 | 8B0D A8703600      | mov ecx,[<std::cin>]
00359598 | E8 4E7BFFFF        | call crackme.3510EB            ; cin >> password
003595A0 | 8D45 AC            | lea eax,[ebp-54]               ; "4ACE00F"
003595A3 | 50                 | push eax
003595A4 | 8D8D 64FFFFFF      | lea ecx,[ebp-9C]               ; 用户输入  ← 劫持点2
003595AA | 51                 | push ecx
003595AB | E8 0F7FFFFF        | call crackme.3514BF            ; operator==
003595B3 | 0FB6D0             | movzx edx,al
003595B6 | 85D2               | test edx,edx
003595B8 | 74 1D              | je crackme.3595D7              ; 相等 → 成功
; ---- 成功分支 ----
003595BA | 8BF4               | mov esi,esp
003595BC | 6A 40              | push 40                        ; MB_ICONINFO
003595BE | 68 1C2F3600        | push crackme.362F1C            ; L"Done"
003595C3 | 68 282F3600        | push crackme.362F28            ; L"Good Job bro! Keep going :)"
003595C8 | 6A 00              | push 0
003595CA | FF15 4C713600      | call dword ptr ds:[<MessageBoxW>]
003595D7 | EB 41              | jmp crackme.35961A
; ---- 失败分支 ----
003595D9 | 8BF4               | mov esi,esp
003595DB | 68 6C2F3600        | push crackme.362F6C            ; "cls"
003595E0 | FF15 48723600      | call dword ptr ds:[<system>]
003595F0 | 68 702F3600        | push crackme.362F70            ; "user not registered! :( \n "
003595FB | E8 577DFFFF        | call crackme.351357            ; cout <<
00359605 | 68 902F3600        | push crackme.362F90            ; "pause"
0035960A | FF15 48723600      | call dword ptr ds:[<system>]
; ---- 析构 + SEH 恢复 + ret ----
0035961A | ...                | （局部 std::string 析构 ×4）
0035968B | C3                 | ret
```

### 4.3 栈帧布局（`sub esp,154` / 栈帧 0x160）

| 区域 | 用途 |
|---|---|
| `[ebp-30]` | `std::string str_Nick`（硬编码 `"Nick"`） |
| `[ebp-54]` | `std::string str_key`（硬编码 `"4ACE00F"`） |
| `[ebp-78]` | `std::string username`（用户输入，劫持点1 原操作数） |
| `[ebp-9C]` | `std::string password`（用户输入，劫持点2 原操作数） |
| `[ebp-4]` | 析构状态机计数器（编译器生成的 EH state） |
| `[ebp-C]` / `[ebp-10]` | SEH 链指针 / stack cookie（`xor eax,ebp`） |

> `mov ecx,55 + rep stosd` 把 `[ebp-160]` 起 0x154 字节填 `0xCC`，是 MSVC Debug 的未初始化栈标记。

---

## 5. 关键逻辑分析

### 5.1 第一关：Username == "Nick"

```asm
00359560 | lea eax,[ebp-30]     ; 参数1 = "Nick"
00359564 | lea ecx,[ebp-78]     ; 参数2 = 用户输入   ← 关键
00359568 | call crackme.3514BF  ; std::string::operator==
00359570 | movzx edx,al         ; bool 返回值零扩展到 edx
00359573 | test edx,edx
00359575 | je  crackme.3595D9   ; 0 → 失败分支
```

**结论**：`username` 必须等于 **`Nick`**。注意调试器把 `[ebp-30]` 注解成 `"Nick"` 是真实字符串内容，不是 ASCII 误读。

### 5.2 第二关：Password == "4ACE00F"

```asm
003595A0 | lea eax,[ebp-54]     ; 参数1 = "4ACE00F"
003595A4 | lea ecx,[ebp-9C]     ; 参数2 = 用户输入   ← 关键
003595AB | call crackme.3514BF
003595B3 | movzx edx,al
003595B6 | test edx,edx
003595B8 | je  crackme.3595D7   ; 非0 → 成功
```

**结论**：`password` 必须等于 **`4ACE00F`**（形似哈希截断串，实为明文硬编码）。

### 5.3 `movzx edx,al` 的作用

`operator==` 返回 `bool`（1 字节，位于 `al`）。`movzx` 把它零扩展到 32 位 `edx`，清掉高 24 位垃圾数据，保证后续 `test edx,edx` 判断绝对可靠。**爆破时无需动这条指令**——只要喂给比较函数的两个参数同址，`al` 恒为 1。

### 5.4 失败处理

失败分支执行 `system("cls")` → `cout << "user not registered! :( "` → `system("pause")`，与 01 号题的“静默退出”不同，这题会明确打印失败信息。

### 5.5 旁支：反调试桩 `0x00359D60`

```asm
00359D60 | push ebp / mov ebp,esp / sub esp,8
00359D66 | mov [ebp-4],ecx              ; this
00359D72 | movzx edx,byte ptr [ecx]     ; 取串首字符
00359D77 | je  00359D91                 ; 空串返回
00359D79 | cmp dword ptr [366754],0     ; 全局“监控线程ID”
00359D80 | je  00359D91
00359D82 | call ds:[<GetCurrentThreadId>]
00359D88 | cmp dword ptr [366754],eax
00359D8E | jne 00359D91
00359D90 | 90                           ; ← 命中后的动作被 nop（空桩/已补丁）
00359D91 | mov esp,ebp / pop ebp
```

**结论**：框架在，动作被 `nop`，属哑弹，不影响爆破。

### 5.6 流程图

```mermaid
flowchart TD
    A([开始]) --> B[构造 str_Nick / str_key]
    B --> C[/cout Username:  /]
    C --> D[/cin >> username/]
    D --> E{username == "Nick" ?}
    E -- 否 --> Z[cls + user not registered! + pause]
    E -- 是 --> F[/cout password: /]
    F --> G[/cin >> password/]
    G --> H{password == "4ACE00F" ?}
    H -- 否 --> Z
    H -- 是 --> I[MessageBoxW: Good Job bro!]
    I --> J([析构 + ret])
    Z --> J
```

---

## 6. 还原的伪代码

```cpp
#include <iostream>
#include <string>
int main() {
    std::string nick = "Nick";          // [ebp-30]
    std::string key  = "4ACE00F";       // [ebp-54]
    std::string username, password;     // [ebp-78] / [ebp-9C]

    std::cout << "Username:  ";
    std::cin  >> username;
    if (!(username == nick)) {          // call 3514BF + movzx + test + je
        system("cls");
        std::cout << "user not registered! :( \n ";
        system("pause");
        return 0;
    }

    std::cout << "password: ";
    std::cin  >> password;
    if (password == key) {              // 相等才进成功分支
        MessageBoxW(nullptr, L"Good Job bro! Keep going :)", L"Done", MB_ICONINFO | MB_OK);
    }
    return 0;
}
```

---

## 7. 正确输入

```
Username:  Nick
password:  4ACE00F
```

→ 弹出 `Done` / `Good Job bro! Keep going :)` ✅

---

## 8. 爆破方案（参数劫持，不改跳转）

思路：**不碰比较函数内部，把它第二个操作数改成与第一个同址**，让 `operator==("Nick","Nick")` 恒真。比改 `je→jmp` 更隐蔽——`call` 照常执行，反调试/完整性检测更难察觉。

### 8.1 补丁表

| 位置（会话地址） | 原指令 | 原机器码 | patched 指令 | patched 机器码 | 含义 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `00359564` | `lea ecx,[ebp-78]` | `8D 4D 88` | `lea ecx,[ebp-30]` | `8D 4D D0` | ecx 改指 `"Nick"` |
| `003595A4` | `lea ecx,[ebp-9C]` | `8D 4D 64` | `lea ecx,[ebp-54]` | `8D 4D AC` | ecx 改指 `"4ACE00F"` |

> 只改机器码**第 3 个字节**（偏移补码）：`0x88→0xD0`、`0x64→0xAC`。`[ebp-9C]` 的 8 位补码恰为 `0x64`，别和 `'d'` 混淆。

### 8.2 x32dbg 操作步骤

1. 拖入 `CrackMe.exe`，`F9` 跑到输入提示后 `F12` 暂停（或直接在 `00359564` 下断点）。
2. 反汇编窗口选中 `00359564` 那行 → 按**空格**（中文界面「汇编」）→ 输入 `lea ecx,[ebp-30]` → 确定。
3. 同样改 `003595A4` → `lea ecx,[ebp-54]`。
4. 按 **`Ctrl+P`**（中文：**补丁**窗口）→ **全选** → **修补文件** → 另存为 `CrackMe_patch.exe`（**务必手敲 `.exe` 后缀**）。
5. 关掉调试器，双击 `CrackMe_patch.exe`，随便输啥都弹 `Good Job bro! Keep going :)` ✅

### 8.3 备选：改跳转（对比）

| 方案 | 改动量 | 特点 |
| :--- | :--- | :--- |
| 改操作数（本文） | 2 字节 | `call` 仍执行，恒真，隐蔽 |
| `je`→`nop`(2字节) / 改 `jmp` | 2 处跳转 | 通用粗暴，跳过判断 |

---

## 9. 踩坑与心得

1. **`cmp eax,21` 式的 ASCII 注释陷阱（本类题通用）**：01 题里 `21:'!'` 是数值；本题调试器把 `[ebp-30]` 显示成 `"Nick"` 则是真字符串——**要看指令语义（`cmp` 比数值 / `call operator==` 比内容），别只看注释**。
2. **`lea` 拿的是地址不是内容**：`lea eax,[ebp-30]` 等价于 `eax = &str_Nick`，真正取内容的是 `call 3514BF` 内部。
3. **`sub esp,154` 大半是 Debug 开销**：`rep stosd` 填 `0xCC`、`stack cookie`（`xor eax,ebp`）、4 个 `std::string` 析构状态机，真正有意义的只有 4 个 string 对象。
4. **`movzx edx,al` 不是校验**：它只是把 `bool` 返回值洗干净给 `test` 用，改它没意义，改它前面的参数才有意义。
5. **DIE 的 Heur Packer 别迷信**：`.textbss` RWX + 段偏移异常是 MSVC Debug 标配，不是真壳。
6. **打补丁前先 `F12` 暂停**：运行态直接 `Ctrl+P` 可能补丁列表为空；打不上就重启 x32dbg 重来（调试器吸附会导致补丁写不进）。
7. **ASLR**：`0x00359xxx` 是本次会话基址，写报告/写脚本一律用**偏移**（`0x594B0`、`0x59564`）而非绝对地址。

---

## 10. 后续可练

- [ ] 跟进去 `3514BF`，确认是 `memcmp` 还是逐字符循环，练「比较函数算法还原」
- [ ] 把 `"4ACE00F"` 改成运行时计算（如 `key ^ 0x5A`），再练一遍算法还原 + 写 Keygen
- [ ] 把 `MessageBoxW` 改成 `MessageBoxA`，练导入表补丁
- [ ] 找 `366754` 的交叉引用，把反调试桩的 `nop` 还原成原指令，看原版会干什么
- [ ] 用 010 Editor 按文件偏移静态打同样的补丁（练 VA → File Offset 换算）

---

## 附录 A：环境信息

| 项目 | 内容 |
|---|---|
| OS | Windows 10 x64 |
| 静态分析 | Detect It Easy 3.21 |
| 动态分析 | x32dbg（32 位调试器） |
| 编译器 | MSVC 19.27.29112（VS2019，Debug x86） |
| ImageBase | `0x00400000`（本次装载 `0x00359000`） |
| 反汇编来源 | x32dbg CPU 反汇编窗口 |

## 附录 B：关键偏移速查

| 含义 | RVA（相对 ImageBase） |
|---|---|
| `main` | `0x004594B0` → RVA `0x000594B0` |
| 账号比较 `lea ecx` | RVA `0x00059564` |
| 密码比较 `lea ecx` | RVA `0x000595A4` |
| 成功分支 MessageBoxW | RVA `0x000595CA` |
| 反调试桩 | RVA `0x00059D60` |
| 全局“监控线程ID” | RVA `0x00266754`（`366754`） |
| 字符串 `"Nick"` | RVA `0x00262EE8` |
| 字符串 `"4ACE00F"` | RVA `0x00262EF0` |

## 附录 C：仓库说明

本仓库仅存放**逆向分析报告**，不包含任何样本二进制、商业软件代码或第三方题目文件。

所有分析样本均为**本人自写练习程序**，仅用于学习交流。

---

*本报告仅用于学习交流，不含任何商业软件代码或第三方受版权保护的样本。*