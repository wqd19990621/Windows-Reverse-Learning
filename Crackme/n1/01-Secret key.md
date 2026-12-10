# 01 - 基础 CrackMe（双整数校验）逆向分析报告

> **分析日期**：2026-12-07
> **分析工具**：x64dbg
> **样本环境**：Windows x64 / MSVC 编译（Debug 特征）
> **难度自评**：★☆☆☆☆（入门）
> **耗时**：约 30 分钟

---

## 1. 样本概述

| 项目 | 内容 |
|---|---|
| 样本名称 | crackme01 |
| 架构 | x64 |
| 编译器 | MSVC（Debug 特征明显） |
| 保护 | 无壳、无反调试 |
| 程序类型 | 命令行 CrackMe（输入验证） |
| 目标 | 找出正确输入 |

**一句话描述**：程序要求输入两个整数，两关校验全部通过后打印 Congratulations。

---

## 2. 分析目标

- [x] 理解程序整体流程
- [x] 定位关键校验点
- [x] 还原校验逻辑
- [ ] 写出注册机（本例为硬编码比较，无需注册机）
- [ ] 绕过反调试（本例无反调试）

---

## 3. 静态信息

### 3.1 字符串

| 地址 | 内容 | 用途推测 |
|---|---|---|
| `7FF61F964000` | `"Enter Your Number : "` | 第一个输入提示 |
| `7FF61F964015` | `"%i"` | scanf 格式串 |
| `7FF61F964018` | `"Enter The Secret Key : "` | 第二个输入提示 |
| `7FF61F964030` | `"Congratulations, you have completed the challenge!"` | 成功提示 |

### 3.2 导入函数（推测）

| 地址 | 推测函数 | 依据 |
|---|---|---|
| `0x7FF61F961600` | `system`（清屏/初始化） | 无参数调用，位于 main 开头 |
| `0x7FF61F962560` | `printf` | 参数为字符串指针（rcx） |
| `0x7FF61F962510` | `scanf` | 参数为格式串 + 变量地址（rcx + rdx） |

> 实际函数名需在调试器 Import 表确认，此处为基于调用约定的推测。

---

## 4. 动态分析

### 4.1 主函数定位

程序入口 → CRT 启动代码 → `main`（地址 `0x7FF61F9614B0`）。

**定位方法**：入口点单步，找第一个 `call` 到用户代码的函数；或对提示字符串下内存断点，回溯调用者。

### 4.2 主函数反汇编（节选）

```asm
00007FF61F9614B0 | 55                | push rbp
00007FF61F9614B1 | 48:89E5           | mov rbp,rsp
00007FF61F9614B4 | 48:83EC 30        | sub rsp,30
00007FF61F9614B8 | E8 43010000       | call 7FF61F961600          ; system("cls")
00007FF61F9614BD | 48:8D05 3C2B0000  | lea rax,[7FF61F964000]     ; "Enter Your Number : "
00007FF61F9614C4 | 48:89C1           | mov rcx,rax
00007FF61F9614C7 | E8 94100000       | call 7FF61F962560          ; printf
00007FF61F9614CC | 48:8D45 FC        | lea rax,[rbp-4]            ; &num
00007FF61F9614D0 | 48:8D0D 3E2B0000  | lea rcx,[7FF61F964015]     ; "%i"
00007FF61F9614D7 | 48:89C2           | mov rdx,rax
00007FF61F9614DA | E8 31100000       | call 7FF61F962510          ; scanf("%i", &num)
00007FF61F9614DF | 8B45 FC           | mov eax,[rbp-4]
00007FF61F9614E2 | 83F8 21           | cmp eax,21                 ; 校验1
00007FF61F9614E5 | 75 39             | jne 7FF61F961520           ; 失败跳转
00007FF61F9614E7 | 48:8D05 2A2B0000  | lea rax,[7FF61F964018]     ; "Enter The Secret Key : "
00007FF61F9614EE | 48:89C1           | mov rcx,rax
00007FF61F9614F1 | E8 6A100000       | call 7FF61F962560          ; printf
00007FF61F9614F6 | 48:8D45 F8        | lea rax,[rbp-8]            ; &key
00007FF61F9614FA | 48:8D0D 142B0000  | lea rcx,[7FF61F964015]     ; "%i"
00007FF61F961501 | 48:89C2           | mov rdx,rax
00007FF61F961504 | E8 07100000       | call 7FF61F962510          ; scanf("%i", &key)
00007FF61F961509 | 8B45 F8           | mov eax,[rbp-8]
00007FF61F96150C | 83F8 66           | cmp eax,66                 ; 校验2
00007FF61F96150F | 75 0F             | jne 7FF61F961520           ; 失败跳转
00007FF61F961511 | 48:8D05 182B0000  | lea rax,[7FF61F964030]     ; 成功提示
00007FF61F961518 | 48:89C1           | mov rcx,rax
00007FF61F96151B | E8 40100000       | call 7FF61F962560          ; printf
00007FF61F961520 | B8 00000000       | mov eax,0                  ; return 0
00007FF61F961525 | 48:83C4 30        | add rsp,30
00007FF61F961529 | 5D                | pop rbp
00007FF61F96152A | C3                | ret
```

---

## 5. 关键逻辑分析

### 5.1 栈帧布局

`sub rsp,30`（48 字节）的构成：

| 区域 | 大小 | 用途 |
|---|---|---|
| `[rbp-4]` | 4 字节 | `int num` |
| `[rbp-8]` | 4 字节 | `int key` |
| Shadow Space | 32 字节 | x64 调用约定预留（调用 printf/scanf 用） |
| 对齐填充 | 8 字节 | 栈 16 字节对齐 |

### 5.2 第一关：Number == 0x21

```asm
mov eax,[rbp-4]      ; eax = num
cmp eax,21           ; 比较 0x21 (十进制 33)
jne 7FF61F961520     ; 不等 → 跳失败
```

**结论**：`num` 必须等于 **33**（0x21）。调试器注释 `'!'` 仅为 ASCII 显示，实际比较数值。

### 5.3 第二关：Secret Key == 0x66

```asm
mov eax,[rbp-8]      ; eax = key
cmp eax,66           ; 比较 0x66 (十进制 102)
jne 7FF61F961520     ; 不等 → 跳失败
```

**结论**：`key` 必须等于 **102**（0x66）。

### 5.4 失败处理

两个 `jne` 均跳至 `0x1520`（`mov eax,0; ret`），**静默退出，不打印任何错误信息**。

### 5.5 流程图

```mermaid
flowchart TD
    A([开始]) --> B[system 清屏]
    B --> C[/输入 Number/]
    C --> D{Number == 33 ?}
    D -- 否 --> Z[return 0]
    D -- 是 --> E[/输入 Secret Key/]
    E --> F{Key == 102 ?}
    F -- 否 --> Z
    F -- 是 --> G[打印 Congratulations]
    G --> Z
    Z --> H([结束])
```

---

## 6. 还原的伪代码

```cpp
int main() {
    int num;   // [rbp-4]
    int key;   // [rbp-8]

    system("cls");

    printf("Enter Your Number : ");
    scanf("%i", &num);
    if (num != 0x21) return 0;      // 33

    printf("Enter The Secret Key : ");
    scanf("%i", &key);
    if (key != 0x66) return 0;      // 102

    printf("Congratulations, you have completed the challenge!");
    return 0;
}
```

---

## 7. 正确输入

```
Enter Your Number : 33
Enter The Secret Key : 102
```

或十六进制输入（`%i` 支持 0x 前缀）：

```
Enter Your Number : 0x21
Enter The Secret Key : 0x66
```

---

## 8. 踩坑与心得

1. **调试器 ASCII 注释会误导**：`21:'!'`、`66:'f'` 只是显示，实际比的是数值，不是字符。
2. **`sub rsp,30` 不是全给变量**：0x20 是 Shadow Space，只有 0x10 是局部变量 + 对齐。
3. **`lea` 加载字符串拿的是地址，不是内容**：`lea rax,[addr]` 等价 `rax = addr`，不访问内存。
4. **失败静默退出**：`jne` 直接跳到 `ret`，不打印错误，容易误以为程序“没反应”。
5. **x64 调用约定**：rcx/rdx/r8/r9 传前四个参数，`scanf` 的格式串在 rcx、变量地址在 rdx。

---

## 9. 后续可练

- [ ] 把 `cmp eax,21` 改成 `cmp eax,0x1234`，重编译，练“从反汇编读出正确输入”
- [ ] 加 `if (num > 100)` 分支，练条件跳转方向判断
- [ ] 改成 `scanf("%s")` + `strcmp`，练字符串比较的汇编形态
- [ ] 加一个异或运算 `key ^ 0x5A == 0x3C`，练算法还原

---

## 附录 A：环境信息

- OS：Windows 10 x64
- 调试器：x64dbg
- 编译器：MSVC（Debug x64）
- 反汇编来源：x64dbg 反汇编窗口

---

## 附录 B：仓库说明

本仓库仅存放**逆向分析报告**，不包含任何样本二进制、商业软件代码或第三方题目文件。

所有分析样本均为**本人自写练习程序**，仅用于学习交流。

---

*本报告仅用于学习交流，不含任何商业软件代码或第三方受版权保护的样本。*