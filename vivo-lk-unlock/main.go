package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"vivo-lk-unlock/pkg/fastboot"
	"vivo-lk-unlock/pkg/lkpatch"
	"vivo-lk-unlock/pkg/vendorboot"
)

func usage() {
	fmt.Fprint(os.Stderr, `vivo-lk-unlock (Go 版 vivo MTK LK Patcher + Fastboot 挑战读取/解锁工具)

用法:
  # 1. 一键修补 LK (内置默认密钥，无需 -key!)
  vivo-lk-unlock patch  -in lk_orig.img -out lk_patched.img

  # 2. 一键解锁 / 回锁 Bootloader (内置默认私钥，无需 -key!)
  vivo-lk-unlock unlock [-serial <serial>]
  vivo-lk-unlock lock   [-serial <serial>]

  # 3. 清理 vendor_boot 中的反 Root 内核模块 (vr.ko / vklp.ko 及 modules.* 索引，保留 AVB 元数据)
  vivo-lk-unlock clean-vendor-boot -in vendor_boot.img -out vendor_boot_clean.img [-targets vr,vklp]

  # 4. 可选高级用法 (自定义密钥 / 读取 Fastboot 挑战 Token / 发送原始命令):
  vivo-lk-unlock keygen -out my_key.pem
  vivo-lk-unlock patch  -in lk_orig.img -out lk_custom.img -key my_key.pem [-cmd xingc|veify]
  vivo-lk-unlock unlock -key my_key.pem [-cmd xingc|veify] [-serial <serial>]
  vivo-lk-unlock lock   -key my_key.pem [-cmd xingc|veify] [-serial <serial>]
  vivo-lk-unlock token  [-serial <serial>]
  vivo-lk-unlock raw    [-serial <serial>] <fastboot_command>
`)
}

func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, fmt.Errorf("failed to decode PEM from %s", path)
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key in %s is not RSA", path)
		}
		return rk, nil
	}
	return x509.ParsePKCS1PrivateKey(blk.Bytes)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outPath := fs.String("out", "vivo_unlock_rsa2048.pem", "输出 RSA-2048 私钥 PEM 路径")
	_ = fs.Parse(args)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(*outPath, pemBytes, 0600); err != nil {
		return err
	}

	pub516, n0inv, err := lkpatch.BuildLibmincryptPub516(&priv.PublicKey)
	if err != nil {
		return err
	}
	pubHash := sha256.Sum256(pub516)
	fmt.Printf("[OK] 已生成自研 RSA-2048 私钥: %s\n", *outPath)
	fmt.Printf("     n0inv:         0x%08x\n", n0inv)
	fmt.Printf("     pub516 SHA256: %s\n", hex.EncodeToString(pubHash[:]))
	return nil
}

func cmdPatch(args []string) error {
	fs := flag.NewFlagSet("patch", flag.ExitOnError)
	inPath := fs.String("in", "", "原版 lk.img 路径")
	outPath := fs.String("out", "", "输出修补后 lk_xingc.img 路径")
	keyPath := fs.String("key", "", "可选: 自定义 RSA-2048 私钥 PEM 路径 (留空则默认使用内置 Xingc 公钥)")
	cmdName := fs.String("cmd", "xingc", "Fastboot 解锁命令名 (5字节, 默认 'xingc')")
	_ = fs.Parse(args)

	if *inPath == "" || *outPath == "" {
		return fmt.Errorf("patch 需要 -in 与 -out 参数")
	}
	orig, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}

	var (
		patched []byte
		info    *lkpatch.PatchInfo
	)
	if *keyPath == "" {
		pub516, derr := hex.DecodeString(lkpatch.BuiltinXingcPub516Hex)
		if derr != nil {
			return derr
		}
		patched, info, err = lkpatch.PatchLKWithPub516(orig, pub516, *cmdName)
	} else {
		priv, kerr := loadPrivateKey(*keyPath)
		if kerr != nil {
			return kerr
		}
		patched, info, err = lkpatch.PatchLK(orig, &priv.PublicKey, *cmdName)
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, patched, 0644); err != nil {
		return err
	}
	fmt.Printf("[OK] LK 修补完成: %s -> %s (%d bytes)\n", *inPath, *outPath, len(patched))
	fmt.Printf("     命令名:         %s\n", info.CmdName)
	fmt.Printf("     n0inv:          %s\n", info.N0InvHex)
	fmt.Printf("     pub516 SHA256:  %s\n", info.PubKeySHA256)
	fmt.Printf("     cert2 长度:     %d -> %d bytes\n", info.OrigCert2Len, info.PatchedCert2Len)
	fmt.Printf("     有效载荷占用:   %d -> %d bytes\n", info.OrigUsedBytes, info.PatchedUsedBytes)
	fmt.Printf("     lk_hdr SHA256:  %s\n", info.LkHdrSHA256)
	fmt.Printf("     lk_pay SHA256:  %s\n", info.LkPayloadSHA256)
	fmt.Printf("     输出 SHA256:    %s\n", info.OutputSHA256)
	return nil
}

func cmdUnlockOrLock(action string, args []string) error {
	fs := flag.NewFlagSet(action, flag.ExitOnError)
	keyPath := fs.String("key", "", "可选: 自定义 RSA-2048 私钥 PEM 路径 (留空则使用内置默认私钥)")
	cmdName := fs.String("cmd", "xingc", "patched LK 中的命令名 (默认 'xingc'，自定义可选 'veify')")
	serial := fs.String("serial", "", "指定 Fastboot 设备序列号 (可选)")
	_ = fs.Parse(args)

	if len(*cmdName) != 5 {
		return fmt.Errorf("-cmd 必须为 5 字节")
	}
	var (
		priv *rsa.PrivateKey
		err  error
	)
	if *keyPath == "" {
		priv, err = lkpatch.BuiltinDefaultPrivateKey()
	} else {
		priv, err = loadPrivateKey(*keyPath)
	}
	if err != nil {
		return err
	}

	dev, err := fastboot.OpenFastboot(*serial)
	if err != nil {
		return err
	}
	defer dev.Close()
	fmt.Printf("[*] 已连接 Fastboot 设备: serial=%s\n", dev.Serial)

	// 1. 确认非 fastbootd
	isUserspace, _, _, err := dev.Command("getvar:is-userspace")
	if err == nil && isUserspace == "yes" {
		return fmt.Errorf("设备处于 fastbootd (is-userspace=yes)，请先重启至 bootloader Fastboot 模式")
	}

	// 2. 获取挑战明文
	token, err := dev.GetInfoUnlock()
	if err != nil {
		return fmt.Errorf("getinfo unlock 失败: %w", err)
	}
	fmt.Printf("[*] 挑战明文 (%dB): %s\n", len(token), token)

	// 3. 本地 RSA-2048 PKCS#1 v1.5 + SHA-256 签名并拼接票据
	digest := sha256.Sum256([]byte(token))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		return fmt.Errorf("RSA 签名失败: %w", err)
	}
	sigHex := hex.EncodeToString(sig) // 512 bytes ASCII hex
	ticket := append([]byte(token), []byte(sigHex)...)
	if len(ticket) < 0x201 || len(ticket) > 0x300 {
		return fmt.Errorf("票据总长度 %d 越界 (LK 要求 513..768 bytes)", len(ticket))
	}

	// 4. download 上传票据
	if err := dev.Download(ticket); err != nil {
		return fmt.Errorf("download 票据失败: %w", err)
	}
	fmt.Printf("[*] 已上传签名票据 (%d bytes)\n", len(ticket))

	// 5. 发送 <cmd> unlock / lock
	fbCmd := fmt.Sprintf("%s %s", *cmdName, action)
	okay, _, infos, err := dev.Command(fbCmd)
	for _, info := range infos {
		fmt.Printf("    [INFO] %s\n", info)
	}
	if err != nil {
		return fmt.Errorf("%s 执行失败: %w", fbCmd, err)
	}
	fmt.Printf("[OK] %s 成功! OKAY %s\n", fbCmd, okay)

	if unlocked, _, _, gerr := dev.Command("getvar:unlocked"); gerr == nil {
		fmt.Printf("[*] getvar:unlocked = %s\n", unlocked)
	}
	return nil
}

func cmdRaw(args []string) error {
	fs := flag.NewFlagSet("raw", flag.ExitOnError)
	serial := fs.String("serial", "", "指定 Fastboot 设备序列号 (可选)")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		return fmt.Errorf("raw 需要一个 fastboot 命令参数")
	}
	dev, err := fastboot.OpenFastboot(*serial)
	if err != nil {
		return err
	}
	defer dev.Close()
	okay, data, infos, err := dev.Command(fs.Arg(0))
	for _, info := range infos {
		fmt.Printf("[INFO] %s\n", info)
	}
	if err != nil {
		return err
	}
	fmt.Printf("OKAY %s\n", okay)
	if len(data) > 0 {
		fmt.Printf("DATA (%dB): %s\n", len(data), string(data))
	}
	return nil
}

func cmdCleanVendorBoot(args []string) error {
	fs := flag.NewFlagSet("clean-vendor-boot", flag.ExitOnError)
	inPath := fs.String("in", "", "原版 vendor_boot.img 路径")
	outPath := fs.String("out", "", "输出清理后的 vendor_boot_clean.img 路径")
	targetsArg := fs.String("targets", "vr,vklp", "逗号分隔的待清理模块名列表 (默认 vr,vklp)")
	_ = fs.Parse(args)

	if *inPath == "" || *outPath == "" {
		return fmt.Errorf("clean-vendor-boot 需要 -in 与 -out 参数")
	}
	var targets []string
	for _, s := range strings.Split(*targetsArg, ",") {
		s = strings.TrimSpace(s)
		if s != "" {
			targets = append(targets, s)
		}
	}
	if len(targets) == 0 {
		return fmt.Errorf("-targets 不能为空")
	}

	raw, err := os.ReadFile(*inPath)
	if err != nil {
		return err
	}
	start := time.Now()
	res, err := vendorboot.CleanVendorBoot(raw, targets, func(line string) {
		fmt.Println(line)
	})
	if err != nil {
		return err
	}
	if err := os.WriteFile(*outPath, res.Output, 0644); err != nil {
		return err
	}
	fmt.Printf("[OK] vendor_boot 清理完成: %s -> %s (%d bytes, 耗时 %s)\n", *inPath, *outPath, len(res.Output), time.Since(start).Round(time.Millisecond))
	fmt.Printf("     Changed:        %v\n", res.Changed)
	fmt.Printf("     Header 版本:    v%d (page=%d)\n", res.Version, res.PageSize)
	fmt.Printf("     压缩模式:       %s\n", res.CompressionMode)
	fmt.Printf("     AVB 保留:       %v\n", res.AvbPreserved)
	fmt.Printf("     输入 SHA256:    %s\n", res.InputSHA256)
	fmt.Printf("     输出 SHA256:    %s\n", res.OutputSHA256)
	return nil
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "patch":
		err = cmdPatch(os.Args[2:])
	case "clean-vendor-boot":
		err = cmdCleanVendorBoot(os.Args[2:])
	case "unlock":
		err = cmdUnlockOrLock("unlock", os.Args[2:])
	case "lock":
		err = cmdUnlockOrLock("lock", os.Args[2:])
	case "token":
		fs := flag.NewFlagSet("token", flag.ExitOnError)
		ser := fs.String("serial", "", "指定 Fastboot 设备序列号 (可选)")
		_ = fs.Parse(os.Args[2:])
		var dev *fastboot.USBDevice
		dev, err = fastboot.OpenFastboot(*ser)
		if err == nil {
			defer dev.Close()
			var tok string
			tok, err = dev.GetInfoUnlock()
			if err == nil {
				fmt.Printf("[OK] serial=%s token(%dB): %s\n", dev.Serial, len(tok), tok)
			}
		}
	case "raw":
		err = cmdRaw(os.Args[2:])
	default:
		usage()
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
		os.Exit(1)
	}
}
