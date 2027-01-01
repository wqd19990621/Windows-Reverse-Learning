# FSG 2.0 壳脱壳分析报告

> 样本：`saolei.exe`（Win32 GUI 扫雷 CrackMe）
> 环境：Windows 7 SP1 x86 虚拟机（Win10 下加壳样本报 `0xC000007B`，无法启动）
> 工具：Detect It Easy 3.21 / OllyDbg 1.10 / LordPE / Import REConstructor 1.7e / CFF Explorer

---

## 一、概述

本报告记录了针对 **FSG 2.0** 压缩壳的完整脱壳过程。目标样本为扫雷游戏程序 `saolei.exe`，使用 FSG 2.0 加壳后得到 `fsg_saolei.exe`。

通过 **ESP 定律 + 硬件执行断点** 定位到 OEP `0x01003E21`，使用 **LordPE 完整转存** 得到内存镜像，再用 **Import REConstructor** 手动指定 IAT 范围重建导入表，最终生成可正常运行的脱壳文件。

| 阶段 | 结果 |
| :--- | :--- |
| OEP 定位 | ✅ `0x01003E21`（RVA `0x3E21`） |
| 内存转储 | ✅ LordPE Dump Full → `dump.exe` |
| IAT 修复 | ✅ RVA `0x1000`，Size `0x1B4` |
| 程序运行 | ✅ 扫雷窗口正常弹出 |
| DIE 识别 | ⚠️ 残留 `.mackt` 节触发启发式告警，不影响运行 |

---

## 二、壳版本识别

### 2.1 加壳前后文件对比

| 属性 | 原始程序 | 加壳程序（FSG 2.0） |
| :--- | :--- | :--- |
| 镜像基址 | `0x01000000` | `0x01000000` |
| 入口点 RVA | `0x00003E21` | `0x00000154` |
| 节区数量 | 3 | 2 |
| 镜像大小 | `0x0003A000` | `0x00039000` |
| 导入表 | 完整导入表（8 个 DLL） | **IAT directory empty** |
| 可运行（Win10） | ✅ | ❌ `0xC000007B` |

> 注：FSG 2.0 会**清空数据目录中的导入表项**，因此静态查看时程序「没有导入任何 DLL」，这是识别 FSG 的关键特征之一。

### 2.2 DIE 检测结果（加壳后）

```
Packer: FSG (2.0)
(Heur) Protection: Generic [Strange sections + Missing DOS + Unreadable resources
                            + IAT directory empty + Zero linker version]
(Heur) Packer: Generic [Imports like UPX (v0.59-0.93) + Section names repeating
                        + Section #1 ("") compressed + Section #0 ("") has wrong
                          offset and size + PE in resources + High entropy]
```

**关键判读点**：

| 特征 | 含义 |
| :--- | :--- |
| `Packer: FSG (2.0)` | 签名命中，壳版本确认 |
| `IAT directory empty` | 导入表被壳抹除，运行时动态重建 |
| `Section #1 ("") compressed` | 节名被清空、数据高熵压缩，FSG 典型手法 |
| `Imports like UPX` | 仅剩 `LoadLibraryA` / `GetProcAddress` 等极少数 API，启发式误判为 UPX |

### 2.3 加壳后入口点代码

```
01000154  87 25 xxxxxxxx   xchg dword ptr ds:[xxxxxxxx], esp   ; 保存原始 ESP
010001CD  78 F3            js  short 010001C2
010001CF  75 03            jnz short 010001D4
010001D1  FF63 0C          jmp dword ptr ds:[ebx+0xC]          ; ★ 跳向 OEP
010001D4  50               push eax
010001D5  55               push ebp
010001D6  FF53 14          call dword ptr ds:[ebx+0x14]        ; kernel32.GetProcAddress
010001D9  AB               stos dword ptr es:[edi]             ; 逐个回填 IAT
010001DA^ EB EE            jmp  short 010001CA
```

`010001D6` + `010001D9` 这个循环就是 **FSG 手工重建 IAT** 的核心：用 `GetProcAddress` 取地址，`stosd` 写进 IAT，因此磁盘文件里看不到导入表。

---

## 三、原始程序 PE 结构（脱壳参考基准）

| 属性 | 值 |
| :--- | :--- |
| 文件类型 | PE32 (32 位) |
| CPU 架构 | x86 (Intel 386) |
| 入口点 RVA | `0x00003E21` |
| 镜像基址 | `0x01000000` |
| 镜像大小 | `0x0003A000` |
| 节区数量 | 3 |
| 子系统 | Windows GUI |
| .text 节属性 | R/E |

| 节区 | 虚拟地址 (RVA) | 属性 |
| :--- | :--- | :--- |
| `.text` | `0x00001000` | R/E（代码） |
| `.data` | — | R/W |
| `.rsrc` | — | R |

**导入表**：完整，8 个 DLL（`msvcrt` / `KERNEL32` / `USER32` / `GDI32` / `ADVAPI32` / `SHELL32` / `WINMM` / `COMCTL32`），IAT 条目均能正常解析。

---

## 四、脱壳过程

### 4.1 原理：ESP 定律

FSG 2.0 入口处通过 `xchg` 保存原始栈顶，解压结束后恢复寄存器并跳向 OEP：

```
xchg esp, [mem]   ; 保存 ESP
...               ; 解压 / 重定位 / 重建 IAT
popad             ; 恢复寄存器
jmp  [ebx+0xC]    ; ★ 跳向 OEP 0x01003E21
```

在 `xchg` 之后对 **ESP 指向的内存地址** 下 **硬件访问断点**，壳解压过程不触碰该区域，`popad` 时触发，随后单步即可落到 OEP。

> ⚠️ FSG 2.0 与 ASPack 的差异：入口不是 `pushad` 而是 `xchg`，且跳 OEP 用的是 `jmp dword ptr [ebx+0xC]` 间接跳转，**必须再按 F8 跟一步**才真正进入原程序代码。

### 4.2 Step 1：定位 OEP

1. OllyDbg 载入 `fsg_saolei.exe`，停在 `01000154`。
2. **F8** 单步过 `xchg`，在堆栈窗口找到保存的原始 ESP 值，**右键 → 断点 → 硬件访问断点（DWORD）**。
3. **Shift+F9** 运行，断在 `popad` 附近。
4. 单步至 `010001D1  FF63 0C  jmp dword ptr ds:[ebx+0xC]`，**F8** 跟入。

落点：

```
01003E21  6A 70            push 0x70
01003E23  68 90130001      push saolei.01001390
01003E28  E8 DF010000      call saolei.0100400C
01003E2D  33 DB            xor ebx, ebx
01003E30  8B3D 8C100001    mov edi, dword ptr ds:[0x100108C]  ; kernel32.GetModuleHandleA
01003E36  FFD7             call edi
01003E38  66:8138 4D5A     cmp word ptr ds:[eax], 0x5A4D      ; 校验 'MZ'
01003E3F  8B48 3C          mov ecx, dword ptr ds:[eax+0x3C]
01003E44  8139 50450000    cmp dword ptr ds:[ecx], 0x4550     ; 校验 'PE'
01003E4C  0FB741 18        movzx eax, word ptr ds:[ecx+0x18]  ; Magic: 0x10B / 0x20B
```

**OEP = `0x01003E21`，RVA = `0x3E21`**，与原始程序完全一致 ✅

> 💡 跟入后若满屏乱码，**右键 → 分析 → 从模块中删除分析**（或 `Ctrl+A` 重新分析代码）即可正常显示。

### 4.3 Step 2：手工确认 IAT 范围

在 OEP 处任选一处 API 调用，例如：

```
01003E8F  FF15 74110001  call dword ptr ds:[0x1001174]   ; msvcrt.__set_app_type
```

在 OD 数据窗口执行 `dd 0x1001174`，向前/向后滚动确定边界：

| 项目 | 地址 | RVA |
| :--- | :--- | :--- |
| IAT 起始 | `0x01001000` | `0x00001000` |
| IAT 结束 | `0x010011B4` | — |
| **大小** | **`0x1B4`** | — |

> 📌 FSG 用 `0x7FFFFFFF` 作为 DLL 之间的分隔标记，读取 IAT 时会看到这个值，它不是有效函数指针，修复时必须清除。

### 4.4 Step 3：LordPE 内存转储

**保持 OD 停在 OEP 不关闭**，操作 LordPE：

| 步骤 | 操作 |
| :--- | :--- |
| 1 | 进程列表选中 `saolei.exe` |
| 2 | **右键 → 修正镜像大小**（Correct ImageSize） |
| 3 | **右键 → 完整转存**（Dump Full）→ 存为 `dump.exe` |
| 4 | PE 编辑器打开 `dump.exe`，确认 **入口点 = `00003E21`**、**镜像基址 = `01000000`** |

> ⚠️ 两个常见错误：
> ① 用 PE 编辑器去改**原始加壳文件**的入口点 —— 此时代码尚未解密，必崩；
> ② 用 OllyDump 并勾选「重建输入表」—— FSG 的分段 IAT 它识别不了，生成的导入表必然损坏。

### 4.5 Step 4：Import REConstructor 修复 IAT

| 字段 | 填写值 | 计算方式 |
| :--- | :--- | :--- |
| 进程 | `saolei.exe` | OD 中暂停的那个 |
| **OEP** | `00003E21` | `0x01003E21 − 0x01000000` |
| **RVA** | `00001000` | `0x01001000 − 0x01000000` |
| **Size** | `000001B4` | 4.3 节实测 |

操作顺序：

1. 点 **获取输入表**（Get Imports）
2. 点 **显示无效的**（Show Invalids）
3. 无效项（含 `0x7FFFFFFF` 分隔标记）**右键 → 剪切指针**（Cut thunks）
4. 确认列表中无红色无效项
5. 点 **修复转储文件**（Fix Dump）→ 选中 `dump.exe`
6. 生成 **`dump_.exe`**

> 💡 若自动搜索失败，可把 Size 临时调大（如 `0x1000`）再获取，靠「剪切无效项」兜底，比范围填小漏函数更稳。

---

## 五、脱壳结果验证

### 5.1 运行验证

✅ 双击 `dump_.exe`，扫雷窗口正常弹出，游戏逻辑、菜单、音效均正常 —— **脱壳成功**。

### 5.2 PE 信息对比

| 属性 | 原始程序 | 加壳程序 | 脱壳后程序 |
| :--- | :--- | :--- | :--- |
| 入口点 RVA | `0x00003E21` | `0x00000154` | `0x00003E21` ✅ |
| 镜像基址 | `0x01000000` | `0x01000000` | `0x01000000` ✅ |
| 节区数量 | 3 | 2 | 4（含 `.mackt`） ⚠️ |
| 导入表 | 完整 | **空** | 完整（重建） ✅ |
| IAT 条目 | 正常解析 | 不可见 | 正常解析 ✅ |
| 可运行 | ✅ | ❌ | ✅ |

### 5.3 DIE 复检结果

```
(Heur) Protection: Generic [Strange sections + Missing DOS + Section #2 (".mackt")
                            has RWX + IAT directory empty + Zero linker version]
(Heur) Packer: Generic [Section names repeating + Section #1 ("") compressed]
(Heur) Debug data: Contains [Portable PDB (release)]
```

**不再出现 `Packer: FSG (2.0)` 签名命中** ✅，仅剩启发式告警。

| 残留告警 | 成因 | 是否影响运行 |
| :--- | :--- | :--- |
| `Section #2 (".mackt") has RWX` | ImportREC 新建节存放重建后的 IAT，是**修复成功的标志** | ❌ 不影响 |
| `IAT directory empty` | 数据目录第 13 项（IAT 目录）为 0；加载器实际依赖第 2 项导入目录 | ❌ 不影响 |
| `Section #1 ("") compressed` | LordPE 转存后节名未整理 | ❌ 不影响 |
| `Zero linker version` | 壳改动 PE 头遗留 | ❌ 不影响 |

> 📌 **判定标准**：脱壳成功以「**程序能正常运行 + OEP 正确 + 导入表可解析**」为准，DIE 的启发式红字只是文件「被动过手术」的痕迹，不等于脱壳失败。

### 5.4 残留问题与清理（可选优化）

| 问题 | 解决方案 |
| :--- | :--- |
| `.mackt` 节名触发壳检测 | CFF Explorer 重命名为 `.idata`，或合并进其他节 |
| 节名为空字符串 | 按原始 PE 补回 `.text` / `.data` / `.rsrc` |
| 镜像大小偏大 | LordPE 重新「修正镜像大小」 |
| IAT 目录项为空 | CFF Explorer 数据目录中补填 RVA `0x1000` / Size `0x1B4` |

---

## 六、总结

### 6.1 脱壳成功标准验证

| 验证项 | 结果 | 说明 |
| :--- | :--- | :--- |
| OEP 定位 | ✅ | `0x3E21`，与原始程序一致 |
| IAT 修复 | ✅ | RVA `0x1000`，Size `0x1B4`，无效项已剪切 |
| 程序运行 | ✅ | 扫雷正常启动 |
| 资源完整性 | ✅ | 转存自内存，`.rsrc` 完整 |
| 壳签名 | ✅ | DIE 不再报 `FSG (2.0)` |

### 6.2 关键技术点

1. **ESP 定律适配 FSG**：入口是 `xchg` 而非 `pushad`，硬件断点下在 `xchg` 之后的 ESP 处；跳 OEP 的 `jmp [ebx+0xC]` 需 **F8 再跟一步**。
2. **IAT 必须手工定位**：FSG 用 `GetProcAddress + stosd` 运行时重建 IAT，磁盘文件里导入表为空，只能从 OEP 附近的 `call [xxxx]` 反查边界。
3. **`0x7FFFFFFF` 分隔标记**：FSG 用它分隔不同 DLL 的 IAT 段，ImpREC 会判为无效项，**必须剪切**，否则运行报 `0xC0000005`。
4. **转储与修复分离**：OllyDump 的「重建输入表」对 FSG 无效，**LordPE 转存 + ImpREC 修复** 是更稳的组合。
5. **系统版本影响**：FSG 2.0 产物在 Win10 下报 `0xC000007B`，**建议在 Win7/XP 虚拟机中完成全流程**。

### 6.3 工具链

| 工具 | 用途 |
| :--- | :--- |
| Detect It Easy 3.21 | 壳版本识别与结果复检 |
| OllyDbg 1.10 | 动态调试，ESP 定律定位 OEP |
| LordPE | 修正镜像大小 + 完整转存 |
| Import REConstructor 1.7e | 手动重建 IAT、修复转储 |
| CFF Explorer | PE 结构微调、清理残留节（可选） |

### 6.4 与 ASPack 脱壳的对比

| 对比项 | ASPack | FSG 2.0 |
| :--- | :--- | :--- |
| 入口特征 | `pushad` | `xchg` |
| 跳 OEP 方式 | `push OEP` + `retn` | `jmp dword ptr [ebx+0xC]` |
| 导入表状态 | 仅剩 2 个 DLL | **完全清空** |
| IAT 修复难点 | 自动搜索基本可用 | 需手工定位边界 + 处理 `0x7FFFFFFF` |
| 推荐修复工具 | Scylla | ImpREC（手工填 RVA/Size） |

---

## 附录：文件清单

| 文件名 | 说明 |
| :--- | :--- |
| `saolei.exe` | 原始未加壳程序 |
| `fsg_saolei.exe` | FSG 2.0 加壳程序 |
| `dump.exe` | LordPE 完整转存文件 |
| `dump_.exe` | ImpREC 修复后的最终脱壳文件 ✅ |

---

## 参考

- [ASPack_Unpacking_Analysis.md](https://github.com/wqd19990621/Windows-Reverse-Learning/blob/main/Unpacking/ASPack/ASPack_Unpacking_Analysis.md) — 本报告结构参考

**最终结论：FSG 2.0 脱壳成功。** 通过 ESP 定律定位 OEP `0x3E21`，LordPE 完整转存内存镜像，Import REConstructor 手工指定 IAT 范围（`0x1000` / `0x1B4`）并剪切 `0x7FFFFFFF` 无效项，修复后的 `dump_.exe` 可正常运行，DIE 不再识别为 FSG 加壳。
