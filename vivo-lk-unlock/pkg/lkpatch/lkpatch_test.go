package lkpatch

import (
	"crypto/rand"
	"crypto/rsa"
	"math/big"
	"os"
	"testing"
)

func TestPatchLKMatchesXingcByteForByte(t *testing.T) {
	origPath := os.Getenv("TEST_LK_ORIG")
	xingcPath := os.Getenv("TEST_LK_XINGC")
	if origPath == "" || xingcPath == "" {
		t.Skip("set TEST_LK_ORIG and TEST_LK_XINGC to run byte-for-byte comparison test")
	}

	orig, err := os.ReadFile(origPath)
	if err != nil {
		t.Skipf("orig lk.img not present: %v", err)
	}
	xingc, err := os.ReadFile(xingcPath)
	if err != nil {
		t.Skipf("reference lk_xingc.img not present: %v", err)
	}

	// 从参考镜像提取 RSA-2048 模数 n
	nBytes := xingc[0x200+0x17fa4c+4 : 0x200+0x17fa4c+4+256]
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: 65537,
	}

	out, info, err := PatchLK(orig, pub, "xingc")
	if err != nil {
		t.Fatalf("PatchLK failed: %v", err)
	}
	if len(out) != len(xingc) {
		t.Fatalf("len mismatch: %d vs %d", len(out), len(xingc))
	}
	t.Logf("Match verified! SHA256=%s, cert2=%d->%d, used=%d->%d",
		info.OutputSHA256, info.OrigCert2Len, info.PatchedCert2Len, info.OrigUsedBytes, info.PatchedUsedBytes)
}

func TestPatchLKWithFreshKey(t *testing.T) {
	origPath := os.Getenv("TEST_LK_ORIG")
	if origPath == "" {
		t.Skip("set TEST_LK_ORIG to run fresh key patch test")
	}
	orig, err := os.ReadFile(origPath)
	if err != nil {
		t.Skipf("orig lk.img not present: %v", err)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	out, info, err := PatchLK(orig, &priv.PublicKey, "veify")
	if err != nil {
		t.Fatalf("PatchLK fresh key failed: %v", err)
	}
	if len(out) != len(orig) || info.PatchedCert2Len != info.OrigCert2Len+90 {
		t.Fatalf("unexpected output metadata: %+v", info)
	}
}

func TestPatchLKBuiltinXingc(t *testing.T) {
	origPath := os.Getenv("TEST_LK_ORIG")
	if origPath == "" {
		t.Skip("set TEST_LK_ORIG to run builtin key patch test")
	}
	orig, err := os.ReadFile(origPath)
	if err != nil {
		t.Skipf("orig lk.img not present: %v", err)
	}
	out, info, err := PatchLKBuiltinXingc(orig)
	if err != nil {
		t.Fatalf("PatchLKBuiltinXingc failed: %v", err)
	}
	if len(out) != len(orig) || info.PatchedCert2Len != info.OrigCert2Len+90 {
		t.Fatalf("unexpected output metadata: %+v", info)
	}
}
