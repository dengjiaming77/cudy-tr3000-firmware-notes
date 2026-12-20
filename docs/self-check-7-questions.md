# 7 问自测：Cudy TR3000 固件分析

> 用途：闭卷复述，检查自己是否真的理解，而不是只会翻报告。  
> 说明：以下答案已做脱敏处理，不包含 root 哈希、硬编码凭据和完整测试域名。

## 1. 怎么确认固件和官方一致？

在 Ubuntu 里先计算文件哈希，再和官方校验文件比对。清单校验用：

```bash
sha256sum -c <官方校验文件>
```

- `sha256sum` 是计算/校验 SHA-256 的工具；
- `-c` 是 check，按清单文件里的“哈希 + 文件名”逐项核对。

本项目实际流程：官方压缩包自带 `md5.txt`，先核对压缩包内固件 MD5；再对固件本体计算 SHA-256，记录身份指纹。注意 OpenWrt 的 `sha256sums` 不包含 Cudy 原厂固件，不能拿它来校验原厂包。

## 2. binwalk 找到了什么，起点在哪？

`binwalk` 扫到 UBI 容器：

- UBI 区段起点约 `0x200800`；
- 具体报出 `UBI erase count header, version: 1` 的偏移是 `0x2008A4`。

`binwalk` 没直接报 Squashfs 是假阴性：rootfs 被包在 UBI 容器里，特征签名被容器头部隔开，需要先拆 UBI，再对每个卷跑 `file`。

## 3. UBI 里三卷分别是什么？

| 卷 | 内容 |
|---|---|
| `kernel` | `file` 识别为 Device Tree Blob v17 / FIT 镜像，内核被打包在 DTB 容器中 |
| `rootfs` | Squashfs 4.0 文件系统 |
| `rootfs_data` | 空卷，运行时作为可写 overlay，带 autoresize |

## 4. Squashfs 解出来后，哪些文件最关键？

至少记住四类：

- `/etc/shadow`：root 密码哈希，判断口令保护强度；
- `/etc/config/rpcd`：LuCI/rpcd 登录与权限配置；
- `/sbin/autoupgrade`：云更新链路与固件校验逻辑；
- `/usr/libexec/login.sh`：telnet 门控开启后的登录入口。

另外还要看：

- `/etc/rc.d/`：真正会自启动的服务；
- `/etc/uci-defaults/10_user`：出厂初始化脚本，用来判断某个分支是否真的会执行（例如 `admin/admin` 假阳性）。

## 5. root 哈希和 rpcd 说明了什么？

- `/etc/shadow` 中 root 使用 MD5-crypt（`$1$`），盐是固定短字符串，不是每台设备随机生成。同版本固件共享同一哈希，离线爆破一旦成功，可得到该版本的统一 root 密码候选；报告未实际破解。
- `/etc/config/rpcd` 使用 `username 'root'`、`password '$p$root'`，表示复用系统 root 密码，并给了 `read '*'` / `write '*'` 全读写权限。
- 不要把 `uci-defaults` 的账号初始化/迁移逻辑和 `rpcd` 的 `$p$root` 配置混在一起说；`admin/admin` 分支在出厂配置下不执行，是假阳性。

## 6. telnet 门控和 autoupgrade 的发现是什么？

**telnet：**

- 启动脚本条件：`[ "$(bdinfo dbg)" == OK ] || return`；
- 标志持久化在 flash，默认未置位，所以默认不监听 23；
- 一旦置位，会拉起 `telnetd`，登录入口 `/usr/libexec/login.sh`，明文开放 23 端口。

**autoupgrade：**

- 更新链路只校验云端下发的 MD5；
- 没有固件签名校验；
- 硬编码认证凭据（已脱敏）；
- 保留测试域名（已脱敏）；
- 属于更新机制设计缺陷/供应链风险，尚未做动态验证，不能直接写成“已确认远程利用”。

## 7. 最后结论和修复建议是什么？

**结论：**

- `admin/admin` 是假阳性：脚本分支不执行，`passwd/shadow/group` 中也没有 `admin`；
- Dropbear 两个 host key 都是 0 字节占位，首次启动生成，不存在固件内置共享私钥。

**处置建议：**

1. 继续使用 OpenWrt 24.10.5，不在原厂固件上长期运行；原厂固件只留作离线研究样本与救砖备份；
2. 管理面（LuCI/SSH）不得暴露到 WAN，局域网内也不要使用弱口令；
3. 不启用原厂固件的云端自动更新、TR-069/EasyCwmp 等远程管理能力；
4. 后续分析同系列固件时，优先核查 `autoupgrade`、`rpcd`、`dropbear` 与 `/etc/uci-defaults` 的有效执行条件，避免把脚本文字直接当成运行时事实。