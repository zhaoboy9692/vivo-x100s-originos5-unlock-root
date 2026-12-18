# vivo X100s (PD2359) OriginOS 5 Bootloader 解锁、去 `vr.ko` 与 APatch 永久 Root 实战指南

本仓库记录了 **vivo X100s（天玑 9300+）OriginOS 5** 从零开始完成 **Bootloader 解锁 -> 清理 `vendor_boot` 中的 `vr.ko` -> 刷入 APatch 获取完整永久 Root** 的全流程实操指南，并附带自研 Go 工具 [`vivo-lk-unlock`](./vivo-lk-unlock/)（支持 LK 修补、`vendor_boot` 反 Root 模块清理与 Fastboot 挑战读取）。

---

## 一、实测机型与系统版本

| 项目 | 实测环境信息 |
| --- | --- |
| **机型 / 型号** | vivo X100s（`V2359A`） |
| **产品代号 / Device** | `PD2359`（固件标识 `PD2309` / `PD2309M`） |
| **硬件平台 (SoC)** | MediaTek 天玑 9300+（`MT6989`，ARM64） |
| **系统版本** | OriginOS 5 — `PD2309_A_15.1.21.3.W10.V000L1` |
| **Android 版本** | Android 15（SDK 35） |
| **内核版本** | `6.1.124-android14-11`（GKI 6.1） |
| **安全补丁级别** | `2025-10-01` |
| **当前槽位与最终状态** | `b` 槽，`unlocked: yes`（`Orange State`），`uid=0(root) context=u:r:magisk:s0`，`vr.ko` 已完全移除 |

> **原厂固件参考**：可在 [https://rom.oppo.help/](https://rom.oppo.help/) 按产品代号（`PD2359` / `PD2309`）检索与当前设备版本号精确一致的原厂固件包，提取 `boot.img`、`init_boot.img`、`vendor_boot.img`、`lk.img` 作为修补源与救砖兜底。  
> **懒人直下（Releases）**：同机型同版本（OriginOS 5 `15.1.21.3`）可直接前往 **[Releases v1.0.0](https://github.com/zhaoboy9692/vivo-x100s-originos5-unlock-root/releases/tag/v1.0.0)** 下载全平台预编译二进制（Windows x64 / macOS arm64 / macOS x64，零外部依赖）、临时 Root APK（`Sesame-r13-rc2`、`SukiSU_Nova`）、已修补的 `lk_15.1.21.3_patched.img`、已去 `vr.ko` 的 `vendor_boot_15.1.21.3_no_vr.img`、已打好 APatch 的 `apatch_11289_0.13.9_boot_15.1.21.3_qwer1234.img`（**SuperKey 密钥：`qwer1234`**）以及全套原厂兜底镜像。

---

## 二、工具编译（`vivo-lk-unlock`）

本仓库内置的 Go 工具 [`vivo-lk-unlock`](./vivo-lk-unlock/) 提供三个核心能力：
1. `patch`：对原厂 `lk.img` 进行修补与签名链更新，输出可解锁的 `lk` 镜像；
2. `clean-vendor-boot`：解析 `vendor_boot` v3/v4（支持 `RAW` / `GZIP` / `LZ4_LEGACY`），物理移除 `vr.ko` / `vklp.ko` 及 8 类 `modules.*` 索引文件，自动切换官方 `liblz4` HC level 3 高压缩并完整保留原有 `DTB`、`recovery` ramdisk 与 `AVB0`/`AVBf` 元数据；
3. `token` / `unlock` / `lock` / `raw`：通过 `libusb` 读取 Fastboot 解锁挑战或执行自定义密钥签名解锁。

### 跨平台静态编译（Windows x64 / macOS arm64 / macOS x64，零外部依赖）

```bash
cd vivo-lk-unlock

# Windows x64
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o vivo-lk-unlock-windows-amd64.exe .

# macOS Apple Silicon (arm64)
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags="-s -w" -o vivo-lk-unlock-darwin-arm64 .

# macOS Intel (x64)
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -ldflags="-s -w" -o vivo-lk-unlock-darwin-amd64 .
```

> 如需在 macOS/Linux 上启用 `token` / `unlock` / `raw` 直连 Fastboot USB，安装 `libusb` 后使用 `CGO_ENABLED=1 go build -o vivo-lk-unlock .` 编译即可。

> **提示**：如需运行带真实镜像的单元测试，可通过环境变量传入本地镜像路径：
> ```bash
> TEST_VENDOR_BOOT=/path/to/vendor_boot.img TEST_LK_ORIG=/path/to/lk_b.img go test -v ./...
> ```

---

## 三、完整操作流程

> [!CAUTION]
> **重要安全提醒**：
> 1. 刷机与解锁会**清除手机全部数据**，请提前做好个人资料备份；
> 2. 操作前务必备份当前设备的原厂 `lk_a`、`lk_b`、`seccfg`、`misc`、`boot`、`init_boot`、`vendor_boot` 镜像到电脑；
> 3. **强烈建议全程不要刷写 `misc` 分区**（不要使用会写入 `boot-fastboot` 标记的切槽 `misc` 镜像），直接修补并刷入当前活动槽 LK 即可一次亮屏开机，避免 5 秒解锁提示后黑屏。

### Step 1：安装临时 Root APK、获取临时 Root 并备份原厂分区

本步骤使用 [Releases v1.0.0](https://github.com/zhaoboy9692/vivo-x100s-originos5-unlock-root/releases/tag/v1.0.0) 中提供的两个**独立 Android APK**（与 Go 工具无关，仅用于在未解 BL 前获取一次内存级临时 Root 以备份原厂分区和写入修补后的 LK，重启即失效）：

| APK 文件 | 作用说明 |
| --- | --- |
| **`Sesame-r13-rc2-arm64-debug.apk`** | **临时 Root 提权执行端**：适配 OriginOS 5 `15.1.21.3`（内核 `6.1.124` / 安全补丁 `2025-10-01`），负责在未解 BL 的系统内完成内存级临时提权并注入临时 su 环境。 |
| **`SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk`** | **临时 Root 权限管理端**：配合 `Sesame` 使用，用于在临时 Root 生效后给 `Shell (com.android.shell)` 授权 `su` 权限，使电脑端可通过 `adb shell su -c ...` 执行分区备份与写入。 |

1. 手机开启「开发者选项 -> USB 调试」，连接电脑确认 `adb` 在线并查看当前活动槽位（示例为 `_b`）：
   ```bash
   adb devices -l
   adb shell getprop ro.boot.slot_suffix
   ```
2. 安装上述两个 APK：
   ```bash
   adb install -r Sesame-r13-rc2-arm64-debug.apk
   adb install -r SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk
   ```
3. **激活临时 Root（防卡死要点）**：
   - 先保持屏幕常亮、关闭后台无关应用，**不要**同时打开其他抢占 Root 的工具；
   - 打开手机上的 **Sesame**，点击激活临时 Root（提示成功后保持常亮，切勿重启）；
   - 打开 **SukiSU Nova**，在「超级用户」列表中为 **`Shell`** 开启 Root 授权；
   - 在电脑终端验证临时 Root 生效：
     ```bash
     adb shell su -c id
     # 预期输出: uid=0(root) gid=0(root) ...
     ```
4. 导出原厂关键分区备份到电脑（以活动槽 `_b` 为例）：
   ```bash
   adb shell su -c "mkdir -p /sdcard/Download/device_backup && \
     dd if=/dev/block/by-name/lk_a of=/sdcard/Download/device_backup/lk_a.img && \
     dd if=/dev/block/by-name/lk_b of=/sdcard/Download/device_backup/lk_b.img && \
     dd if=/dev/block/by-name/seccfg of=/sdcard/Download/device_backup/seccfg.img && \
     dd if=/dev/block/by-name/misc of=/sdcard/Download/device_backup/misc_orig.img && \
     dd if=/dev/block/by-name/boot_b of=/sdcard/Download/device_backup/boot_b.img && \
     dd if=/dev/block/by-name/vendor_boot_b of=/sdcard/Download/device_backup/vendor_boot_b.img"

   adb pull /sdcard/Download/device_backup ./device_backup
   ```

### Step 2：一键修补当前槽 LK（内置默认密钥，无需自定义 `.pem`）

`vivo-lk-unlock` 已内置配对好的默认 RSA-2048 公私钥对，无需手动 `keygen`，直接一行命令修补原厂 `lk_b.img` 即可（也可直接从 Releases 下载已修补好的 `lk_15.1.21.3_patched.img`）：

```bash
./vivo-lk-unlock/vivo-lk-unlock patch \
  -in ./device_backup/lk_b.img \
  -out ./device_backup/lk_b_patched.img
```

> **可选（高级用户自定义密钥）**：如需使用自己生成的私钥，可先运行 `vivo-lk-unlock keygen -out ./my_key.pem`，再在 `patch` 与 `unlock` 时加上 `-key ./my_key.pem`。

### Step 3：写入修补后的当前槽 LK 并进入 Bootloader

将 `lk_b_patched.img` 推送回手机，在临时 Root 下写入当前活动槽 `lk_b`（**全程不动 `misc` 分区**）：

```bash
adb push ./device_backup/lk_b_patched.img /data/local/tmp/lk_b_patched.img
adb shell su -c "dd if=/data/local/tmp/lk_b_patched.img of=/dev/block/by-name/lk_b bs=4096 conv=fsync && sync"

# 写入完成后直接重启至 Bootloader Fastboot
adb reboot bootloader
```

### Step 4：验证 Fastboot 通信、执行解锁并清除数据

> **注意**：`token` 与 `unlock` 子命令需要直连 Fastboot USB，请使用开启 CGO 并链接 `libusb-1.0` 编译的版本（`brew install libusb && CGO_ENABLED=1 go build -o vivo-lk-unlock .`）。

1. **验证 Bootloader Fastboot 通信正常**（只读，不修改设备状态，不清除数据）：
   ```bash
   ./vivo-lk-unlock/vivo-lk-unlock raw getvar:is-userspace
   ./vivo-lk-unlock/vivo-lk-unlock raw getvar:unlocked
   ./vivo-lk-unlock/vivo-lk-unlock raw getvar:current-slot
   ./vivo-lk-unlock/vivo-lk-unlock token
   ```
   **预期输出**（未解锁前 `unlocked` 为 `no`，解锁后为 `yes`）：
   ```text
   1. raw getvar:is-userspace  -> OKAY no
   2. raw getvar:unlocked      -> OKAY no   (解锁后为 OKAY yes)
   3. raw getvar:current-slot  -> OKAY b
   4. token (getinfo+dumpinfo) -> [OK] serial=<serial> token(113B): emmcid=<emmcid>&extra=UNKOWN&key=hedgehog&op=unlock0&seed=...&ver=Alpha0.lk1
   # 如仅测通信无需解锁，可直接重启回桌面：
   5. raw reboot               -> OKAY
   ```
2. **一条命令完成 Bootloader 解锁**（无需自定义 `.pem`，自动使用内置默认私钥读取挑战 Token -> RSA-2048 SHA-256 签名 -> `download` 上传票据 -> 发送 `xingc unlock`）：
   ```bash
   ./vivo-lk-unlock/vivo-lk-unlock unlock
   # 预期输出:
   # [OK] xingc unlock 成功! OKAY
   # [*] getvar:unlocked = yes
   ```
   （若 Step 2 使用了自定义 `-key ./my_key.pem`，此处对应加上 `-key ./my_key.pem`。）
3. **验证解锁状态**：
   ```bash
   fastboot getvar unlocked
   # 预期输出: unlocked: yes
   ```
4. **重启进入官方 Recovery 清除全部数据**（首次解锁必须清数据才能正常解密进系统）：
   ```bash
   fastboot reboot recovery
   ```
   在手机屏幕依次选择 **「清除数据」 -> 「清除所有数据」**，完成后返回重启。屏幕显示 5 秒 `Orange State` 提示后即可正常亮屏进入 OriginOS 5 桌面。

### Step 5：使用 `vivo-lk-unlock` 清理 `vendor_boot` 中的 `vr.ko`

vivo 系统会在启动阶段从 `vendor_boot` 加载反 Root 内核模块 `vr.ko`（`lsmod` 可见 `vr 36864 0 [permanent]`）。在电脑上用 `clean-vendor-boot` 子命令从原版 `vendor_boot.img` 物理移除 `vr.ko` / `vklp.ko` 及全部 `modules.*` 索引：

```bash
./vivo-lk-unlock/vivo-lk-unlock clean-vendor-boot \
  -in ./device_backup/vendor_boot_b.img \
  -out ./device_backup/vendor_boot_clean.img \
  -targets vr,vklp
```

实测对 OriginOS 5 `15.1.21.3` 原版 `vendor_boot.img`（`128 MB`, v4）的输出效果：
- 物理移除 2 个模块：`lib/modules/6.1-gki/vr.ko`、`lib/modules/vr.ko`；
- 同步重写 8 个索引：`modules.dep`、`modules.load`、`modules.load.recovery`、`modules.softdep`（`lib/modules/6.1-gki/` 与 `lib/modules/` 两套目录）；
- `frag 1 ("recovery")`、`DTB`、`AVB0` 与 `AVBf` Footer 原样完整保留，不影响 `fastbootd` 与 Recovery。

### Step 6：修补 `boot.img` 并通过 `fastbootd` 刷入永久 Root

1. 同版本（`15.1.21.3`）可直接从 Releases 下载已修补好的 **`apatch_11289_0.13.9_boot_15.1.21.3_qwer1234.img`**（APatch `0.13.9` / `11289`，**SuperKey 密钥：`qwer1234`**）；如需自定义密钥，将原厂 `boot_b.img` 推送到手机，在 APatch App 中选择该镜像修补并导出到电脑：
   ```bash
   adb push ./device_backup/boot_b.img /sdcard/Download/boot_15.1.21.3.img
   # 在手机 APatch App 中修补完成后拉取回电脑
   adb pull /sdcard/Download/apatch_patched_*.img ./device_backup/
   ```
2. 重启进入 **`fastbootd`**（`is-userspace: yes`），刷入清理后的 `vendor_boot_clean.img` 与 APatch 修补后的 `boot` 镜像：
   ```bash
   adb reboot fastboot

   # 确认处于 fastbootd 且槽位正确
   fastboot getvar is-userspace
   fastboot getvar current-slot

   # 刷入当前活动槽 (示例为 b 槽)
   fastboot flash vendor_boot_b ./device_backup/vendor_boot_clean.img
   fastboot flash boot_b ./device_backup/apatch_patched_*.img
   fastboot reboot
   ```

### Step 7：验证永久 Root 与 `vr.ko` 彻底清除

开机进入桌面并开启 USB 调试后验证：

```bash
adb shell 'su -c "id; lsmod | grep -iE \"^(vr|vklp)[[:space:]]\" || echo NO_VR_MODULE_LOADED"'
```

实机验证通过输出：
```text
uid=0(root) gid=0(root) groups=0(root) context=u:r:magisk:s0
NO_VR_MODULE_LOADED
```

---

## 四、常见问题与救砖排障

### 1. 解锁后显示 5 秒 `Orange State` 提示就黑屏，无法进桌面？
- **原因**：此前刷入过带有 `boot-fastboot` 标记的切槽 `misc` 镜像，导致每次开机被 LK 拦截停留在无画面的隐藏 Bootloader Fastboot 中。
- **解决**：黑屏插线状态下直接切入 `fastbootd` 刷回原版干净 `misc_orig.img` 并切回原槽位：
  ```bash
  fastboot reboot fastboot
  fastboot flash misc ./device_backup/misc_orig.img
  fastboot --set-active=b
  fastboot reboot recovery   # 清一次数据后重启即可正常亮屏开机
  ```

### 2. 刷入 `vendor_boot` 或 `boot` 后不开机怎么办？
- Bootloader Fastboot 运行在 `lk` 分区中，不依赖 `boot` 与 `vendor_boot`。长按 **「电源键 + 音量下键」** 进入 Bootloader Fastboot，刷回原厂备份即可秒还原：
  ```bash
  fastboot flash boot_b ./device_backup/boot_b.img
  fastboot flash vendor_boot_b ./device_backup/vendor_boot_b.img
  fastboot reboot
  ```

---

## 致谢（Credits）

- 特别感谢 **Xingc** 在 MTK vivo 机型 Bootloader 解锁方案上的开源思路与贡献；
- 感谢 **Sesame**、**SukiSU Nova**、**APatch** 及相关开源玩机社区作者们的辛勤付出。

---

## 免责声明

本项目仅供个人设备学习、研究与合法玩机交流使用。刷机与解锁 Bootloader 存在一定风险，操作前请务必完整备份数据与原厂分区镜像，一切操作后果由操作者自行承担。
