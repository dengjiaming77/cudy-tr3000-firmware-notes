# Cudy TR3000 原厂固件静态分析报告（脱敏版）

- **分析对象**：Cudy TR3000 256MB v1 原厂固件 `TR3000_256MB_Flash-R103-2.5.42-20261103-160202-sysupgrade.bin`
- **固件版本**：R103-2.5.42（打包时间 2026-11-03 16:02:02）
- **分析日期**：2026-12-19
- **复核日期**：2026-12-26
- **分析环境**：隔离 Ubuntu 虚拟机，离线副本 `work/cudy-vendor.bin`
- **边界声明**：仅对本人自有设备与厂商官网公开固件做静态分析，未对第三方设备、校方系统或公网服务进行测试；未进行漏洞利用。被测设备已刷入 OpenWrt 24.10.5，本报告描述的是原厂固件本身。

## 摘要

本报告对 Cudy TR3000 256MB v1 的 R103-2.5.42 原厂固件进行了拆分与静态审计。固件采用「UBI 容器 + Squashfs rootfs」结构，基于 OpenWrt 21.02-SNAPSHOT 构建。共确认 3 类安全设计问题：固定盐的 root MD5-crypt 哈希被 SSH 与 Web 管理面共用；自动升级链路只校验云端下发的 MD5、无固件签名且硬编码认证凭据，并保留了测试域名；telnet 服务受 `bdinfo dbg` 调试标志门控，而该判断依赖 bdinfo 数据的 RSA 验签，只有门控返回 OK 时才会暴露明文登录入口，缺少 Cudy 私钥或真机合法 bdinfo 数据时无法伪造 OK。同时排除了两项容易误判的问题：`$p$admin` 固定账号所在分支在出厂配置下不会执行，Dropbear host key 为 0 字节占位，不存在共享主机私钥。

这些问题属于设计缺陷与攻击面放大，**不构成可直接远程利用的 0-day**。本次已静态复核 telnet 门控链，未回刷原厂真机做动态验证。

---

## ① 设备信息

| 项目 | 内容 |
|---|---|
| 品牌/型号 | Cudy TR3000 256MB v1 |
| SoC | MediaTek MT7981B，双核 ARM Cortex-A53，1.3 GHz |
| 架构 | `aarch64_cortex-a53` |
| 内存/存储 | 512 MB RAM / 256 MB NAND Flash |
| 接口 | 2.5G WAN ×1、1G LAN ×1、USB 3.0 ×1 |
| 原厂固件 | `TR3000_256MB_Flash-R103-2.5.42-20261103-160202-sysupgrade.bin` |
| 系统基底 | OpenWrt 21.02-SNAPSHOT（厂商定制构建） |
| 当前运行系统 | OpenWrt 24.10.5（r29087，Linux 6.6.119） |
| 分析材料 | 官方压缩包解出的固件副本，未修改 |

**分析边界**：拆解、解包与命令审计均在 Ubuntu 离线副本上完成；设备已刷 OpenWrt，本报告不对改造后的运行状态负责。

---

## ② 固件来源与完整性校验

### 2.1 官方来源

- 下载页：<https://www.cudy.com/en-cis/pages/download-center/tr3000-256mb-1-0>
- 官方压缩包：`m_upgrade_TR3000_256MB_Flash-R103-2.5.42-20261103-160202-sysupgrade_82672.zip`
- 压缩包大小：28,522,607 字节（约 27.2 MiB）
- 压缩包 SHA-256：`1145457186a84b0b20af656d6ebfa9e90d977484ef33c512486ef01e9c3ecaa5`

压缩包内含两个文件：

| 文件 | 大小 | 说明 |
|---|---:|---|
| `md5.txt` | 96 字节 | 厂商提供的校验值 |
| `TR3000_256MB_Flash-R103-2.5.42-20261103-160202-sysupgrade.bin` | 32,247,331 字节 | 固件本体 |

> Windows 资源管理器中若隐藏扩展名，`md5.txt` 会只显示成 `md5`（类型“文本文档”），不是另一个没有扩展名的文件。

### 2.2 校验结果

`md5.txt` 记录的固件 MD5：

```text
916cd586105475263efc7f0f1b2036ac  TR3000_256MB_Flash-R103-2.5.42-20261103-160202-sysupgrade.bin
```

从官方压缩包解出的固件本体，实测 MD5 与 `md5.txt` 一致：

```text
MD5    916cd586105475263efc7f0f1b2036ac
```

同一份官方固件本体的 SHA-256：

```text
SHA-256  8127d00dadd8c5fcb0a5820442149c00dc4a96b5c1fd2dccad6c44808b7be4e9
```

分析副本大小为 32,247,331 字节。复核方式：

```bash
cd work
sha256sum cudy-vendor.bin
# 期望：8127d00dadd8c5fcb0a5820442149c00dc4a96b5c1fd2dccad6c44808b7be4e9  cudy-vendor.bin
```

或用清单方式让 `sha256sum` 给出判定：

```bash
cd work
printf '%s  %s\n' '8127d00dadd8c5fcb0a5820442149c00dc4a96b5c1fd2dccad6c44808b7be4e9' 'cudy-vendor.bin' | sha256sum -c -
# 期望：cudy-vendor.bin: OK
```

### 2.3 关于 OpenWrt 发布校验清单

OpenWrt 24.10.5 发布目录的 `sha256sums` 对应的是 OpenWrt 构建产物，**不包含 Cudy 原厂固件**。因此用 `sha256sum -c sha256sums --ignore-missing` 校验原厂固件时返回 `no file was verified` 属于预期结果，不是文件损坏。原厂固件使用官方压缩包自带的 `md5.txt` 与其 SHA-256 指纹校验。

---

## ③ 分区与容器布局

### 3.1 初步扫描

使用 `binwalk 2.4.3` 扫描完整固件：

- `0x200800` 起为 UBI 区域；`binwalk` 在 `0x2008A4` 报出 `UBI erase count header, version: 1`。
- 全盘扫描未直接报出 Squashfs。

**判断**：未报出 Squashfs 不是“没有 Squashfs”，而是因为 rootfs 被封装在 UBI 容器内，特征签名被容器头部隔开，属于工具扫描的假阴性。前 2 MB 为引导、内核与设备树区域。

### 3.2 UBI 卷结构

用 `ubireader_display_info` 读取到三个 UBI 卷：

| 卷 | 大小/块数 | 实际内容 |
|---|---|---|
| `kernel` | 3,559,347 字节 | `file` 识别为 Device Tree Blob v17（FIT 镜像，内核被打包在 DTB 容器中） |
| `rootfs` | 24,603,947 字节 | Squashfs 4.0 文件系统 |
| `rootfs_data` | Block Count 0 | 空卷，运行时作为可写 overlay，带 autoresize |

UBI 关键参数：PEB 大小 131072 字节，VID header offset `0x800`，data offset `0x1000`。

### 3.3 提取过程与空卷处理

- `ubireader_extract_files -o work/out work/cudy-vendor.bin`：失败，报 `UBIFS Fatal: Super block error: Wrong node type.`。原因是对 `rootfs_data` 空卷（全 `0xFF`）尝试按 UBIFS 解析。
- 改为 `ubireader_extract_images -o work/img work/cudy-vendor.bin`：退出码 0，三卷分别导出为镜像文件。
- 导出目录：`work/img/cudy-vendor.bin/`；其中 `rootfs` 卷约 24 MB，`rootfs_data` 为 0 字节，`kernel` 约 3.6 MB。

> 注意：`ubireader_extract_images` 生成的 `.ubifs` 后缀只是统一命名，不代表卷内容一定是 UBIFS；必须以 `file` 读出的魔数为准。

---

## ④ 文件系统

对导出的 rootfs 卷执行 `file`：

```text
Squashfs filesystem, little endian, version 4.0, xz compressed, 24,603,947 bytes, 3897 inodes, blocksize 262144, created Mon Nov 2 07:46:45 2026
```

使用 `unsquashfs` 解出文件树到 `work/tree/`：

- 占用约 102 MB，232 个目录，583 个符号链接，3897 个 inode。
- 顶层目录：`bin dev etc init lib lib64 -> lib mnt overlay proc rom root sbin sys tmp usr var -> tmp www`。
- `rom/`、`overlay/` 为空目录，印证 OpenWrt 的「只读 Squashfs + 可写 overlay」双层根文件系统设计。

读取 `/etc/openwrt_release`：

| 字段 | 值 |
|---|---|
| `DISTRIB_ID` | OpenWrt |
| `DISTRIB_RELEASE` | 21.02-SNAPSHOT |
| `DISTRIB_REVISION` | 2.5.42 |
| `DISTRIB_TARGET` | mediatek/mt7981 |
| `DISTRIB_ARCH` | aarch64_cortex-a53 |
| `DISTRIB_TAINTS` | `no-all busybox override` |

**判断**：厂商基于 OpenWrt 21.02 快照深度定制，`no-all busybox override` 表明 BusyBox 被替换为非标准配置，与官方 OpenWrt 不可直接等同。

---

## ⑤ 服务清单

`/etc/rc.d/` 下共有 **65 个 `S*` 自启动脚本**，覆盖基础网络、LuCI、EasyCwmp/TR-069、CoovaChilli、OpenVPN 占位等。完整列表可通过以下命令复现：

```bash
ls work/tree/etc/rc.d/S* | wc -l
ls work/tree/etc/rc.d/S*
```

与本报告风险判断直接相关的服务：

| 服务/脚本 | 现象 | 判断 |
|---|---|---|
| `telnet` 启动脚本 | 首行条件 `[ "$(bdinfo dbg)" == OK ] || return`；`/usr/libexec/login.sh` 同受该门控；`bdinfo dbg` 依赖 `libbdinfo.so` 对 `/dev/mtd0` 中 bdinfo 数据的 SHA256 + RSA 验签（详见 7.5） | 默认不监听 23；只有签名有效的 bdinfo 使 `bdinfo dbg` 返回 OK 时才拉起 `telnetd`，开放 23 明文入口；不是默认可利用 |
| `S90openvpn` | `/etc/rc.d/` 存在启动链接，但 `/etc/openvpn/` 目录为空 | 是否实际拉起进程未证实，不计入结论 |
| FTP 相关 | `/etc/passwd` 存在 `ftp` 用户，`/home/ftp` 存在 | FTP 服务是否开启、是否可匿名登录未证实，不计入结论 |

**判断**：65 个自启服务本身不等于漏洞，但显著扩大攻击面；telnet 是“受条件门控的明文服务入口”，属于条件风险，不能写成“默认开放 23 端口”。

---

## ⑥ 凭据与配置发现

### 6.1 root 密码哈希

`/etc/shadow` 中 root 条目使用 MD5-crypt 哈希（原始哈希值已脱敏，不在仓库公开）：

```text
root:<redacted-md5-crypt-hash>:18191:0:99999:7:::
```

- 算法：`$1$` 为 MD5-crypt，显著弱于 SHA-512-crypt / yescrypt。
- 盐：短固定字符串，写在固件中，并非每台设备随机生成（盐值已脱敏）。
- 最后修改日期：`18191` 天，约 2019-10-22，早于 2026-11-02 的固件构建时间，说明该哈希沿用了公共模板。
- 影响：同一版本固件的所有设备共享同一 root 哈希；离线爆破一旦成功，即可得到该版本的统一 root 密码候选。本报告未执行口令破解。

### 6.2 Web 管理面凭据同源

`/etc/config/rpcd` 有效配置：

```text
config login
    option username 'root'
    option password '$p$root'
    list read '*'
    list write '*'
```

- `$p$root` 是 rpcd 的占位写法，表示校验系统 `root` 的密码，即与 `/etc/shadow` 中的 root 哈希同源。
- `read '*'` 与 `write '*'` 赋予该登录账户全读全写权限。

**判断**：SSH（若启用密码登录）与 LuCI Web 后台共用同一 root 密码；一次离线爆破可同时威胁两个管理入口。

### 6.3 Dropbear 主机密钥

`/etc/dropbear/` 下两个主机密钥文件：

```text
-rw-r--r-- 1 root root 0 Nov  2 15:46 dropbear_ed25519_host_key
-rw-r--r-- 1 root root 0 Nov  2 15:46 dropbear_rsa_host_key
```

均为 0 字节占位，首次启动时生成，**不存在所有设备共享同一 SSH 主机私钥的问题**。这是查过没问题的项。

### 6.4 `admin/admin` 的假阳性排除

`/etc/uci-defaults/10_user` 中确实能 grep 到：

```sh
uci set rpcd.@login[1].username='admin'
uci set rpcd.@login[1].password='$p$admin'
```

但这段位于：

```sh
if [ -z "$(uci -q get rpcd.@login[1])" ]; then
    ...
fi
```

而固件 `/etc/config/rpcd` 已存在 `config login`，条件不成立，整段不会执行；同时 `/etc/passwd`、`/etc/shadow`、`/etc/group` 中 `admin` 均为 0 命中。因此 **`admin/admin` 不是有效出厂凭据，不纳入结论**。

---

## ⑦ 结论

### 7.1 已确认的问题

| 编号 | 发现 | 证据 | 风险说明 |
|---|---|---|---|
| F-01 | root 凭据使用固定盐 MD5-crypt，且被 LuCI 复用 | `/etc/shadow` 的 `$1$` 哈希（已脱敏）；`/etc/config/rpcd` 的 `$p$root` 与 `read/write '*'` | 同版本固件共享同一哈希；弱哈希便于离线爆破；一旦口令被还原且管理面暴露，SSH/LuCI 可被接管。实际可利用性取决于管理端口暴露范围与口令强度 |
| F-02 | 自动更新链路只校验云端下发的 MD5，无固件签名；硬编码认证凭据；保留测试域名 | `/sbin/autoupgrade` 中硬编码认证凭据（已脱敏）与测试域名（已脱敏）；更新流程仅比对 JSON 中的 MD5 | 若云端、DNS 或传输链路被劫持，攻击者可同时替换固件与 MD5，下发任意固件；测试环境入口扩大攻击面。属于供应链/更新机制设计缺陷，不等于已存在公网可利用漏洞 |
| F-03 | telnet 受调试标志与 bdinfo 验签门控，条件满足时提供明文登录 | `telnet` 启动脚本；`/usr/libexec/login.sh`；`libbdinfo.so` 的 `0x3844` 验签链（详见 7.5） | 默认关闭，不构成默认开放端口；`bdinfo dbg` 仅在 bdinfo 数据通过前 4 字节大端值=2、SHA256 与 RSA 验签时返回 OK；无法伪造时 23 端口不出现，属于条件风险 |
| F-04 | 65 个自启服务 + Web 凭据全读写权限 | `/etc/rc.d/S*` 共 65 个；`rpcd` 的 `read '*'` / `write '*'` | 扩大攻击面，且凭据失陷后缺少最小权限隔离；本身不是独立漏洞，但会放大 F-01 的影响 |

### 7.2 已排除的项

- **`admin/admin` 固定后台账户**：脚本分支未执行，`passwd/shadow/group` 均无 `admin`，属于假阳性。
- **Dropbear 共享主机密钥**：两个 host key 均为 0 字节占位，首次启动生成，不存在固件内置共享私钥。

### 7.3 未证实、未纳入结论的项

- `ftp` 用户与 `/home/ftp` 存在，但 FTP 服务是否启动、是否允许匿名登录未验证。
- `/etc/rc.d/S90openvpn` 存在但 `/etc/openvpn/` 为空，未验证运行时是否实际拉起。
- `autoupgrade` 使用的测试域名是否仍在线、是否有额外鉴权，未做公网探测。
- 未启动 FirmAE/QEMU 模拟，未验证运行时实际可达性。
- 未回刷原厂固件做真机动态验证；当前设备已刷 OpenWrt 24.10.5，原厂 `telnet`/`login.sh` 门控脚本不在当前系统内，无法在其上复现。

### 7.4 总体评价与处置建议

**总体评价**：该版本原厂固件存在一组中高风险的设计弱点，集中在凭据保护与固件更新信任链；未发现可直接远程利用的 0-day。F-01 与 F-02 是报告的核心结论；F-03 是受条件门控的明文服务入口风险，不能表述为默认开放 23 端口；F-04 为风险放大项。

**处置建议**：

1. 继续使用 OpenWrt 24.10.5，不在原厂固件上长期运行；原厂固件只保留为离线研究样本与救砖备份。
2. 管理面（LuCI/SSH）不得暴露到 WAN；局域网内也不要使用弱口令。
3. 不启用原厂固件的云端自动更新、TR-069/EasyCwmp 等远程管理能力。
4. 若未来需要分析同系列其他固件，优先核查 `autoupgrade`、`rpcd`、`dropbear` 与 `/etc/uci-defaults` 的有效执行条件，避免把脚本文字直接当成运行时事实。

### 7.5 telnet 门控复核补充（2026-12-26）

对 `telnet` 相关门控链做了静态复核，结论如下：

- `/etc/init.d/telnet` 与 `/usr/libexec/login.sh` 都以 `bdinfo dbg` 输出 `OK` 为前置条件；不满足时不会启动 `telnetd`，也不会出现登录入口。
- `bdinfo dbg` 的判定依赖 `libbdinfo.so` 对 `/dev/mtd0` 中 bdinfo 数据的校验：读取 56982 字节，前 4 字节按大端解释需为 `2`，随后计算 SHA-256 并执行 RSA 验签；后续 `bdinfo_check_dbg` 仍依赖该签名校验，并解析 hmac、factory 等字段。
- 已验证的伪造尝试均失败：伪造 `/proc/mtd`、伪造 `/proc/sys/dev/flash_uuid`、将 `/dev/mtd0` 置为全零，均无法通过验签。
- 在没有 Cudy 私钥或真机合法 bdinfo 数据的情况下，无法伪造 `bdinfo dbg` 的 `OK` 输出。
- 当前设备已刷 OpenWrt 24.10.5，原厂 `telnet`/`login.sh` 门控脚本已被替换，无法在现系统上直接复现原厂入口；本次未回刷原厂固件做真机动态验证。

因此，F-03 的准确定性是“受条件门控的明文服务入口风险”，不是“默认开放 23 端口”，也不是“OpenWrt 漏洞”。

---

## 附录 A：分析阶段与当前状态

| 阶段 | 内容 | 产出 | 当前状态 |
|---|---|---|---|
| ① 解包 | binwalk → UBI → 文件系统 | 分区表 + 文件树 | 已完成 |
| ② 静态审计 | 读 `/etc`、`/www`、二进制 | 服务清单 + 凭据 + 可疑函数 | 已完成 |
| ③ 跑起来 | QEMU / FirmAE 模拟 | 可访问的模拟系统 | 未完成 |
| ④ 打洞 | 构造 PoC 验证 | 可复现的验证记录 | 未开始，仅限自有设备/模拟环境 |
| ⑤ 出报告 | 七段结构与脱敏发布 | 本仓库文档 | 已完成脱敏稿 |

> 说明：① 解包、② 静态审计、⑤ 报告闭环已经完成；telnet 门控链的静态复核见 7.5。③ 动态模拟与 ④ PoC 验证未开展；当前设备已刷 OpenWrt，未回刷原厂固件做真机验证，不影响当前静态报告的完整性，但已在 7.3 与 7.5 标明边界。

---

## 附录 B：复现材料索引

| 材料 | 路径/说明 |
|---|---|
| 官方固件包 | Cudy 官网 TR3000-256MB 1.0 下载页，R103-2.5.42 |
| 分析副本 | `work/cudy-vendor.bin` |
| UBI 卷镜像 | `work/img/cudy-vendor.bin/` |
| 解包文件树 | `work/tree/` |
| 关键文件 | `tree/etc/shadow`、`tree/etc/config/rpcd`、`tree/etc/rc.d/`、`tree/etc/uci-defaults/10_user`、`tree/sbin/autoupgrade` |
| 官方校验文件 | 压缩包内 `md5.txt` |