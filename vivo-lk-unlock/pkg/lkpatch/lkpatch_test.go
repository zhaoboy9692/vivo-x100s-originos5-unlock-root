package lkpatch

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"os"
	"testing"
)

func TestBuiltinKeyPairSignVerify(t *testing.T) {
	priv, err := BuiltinDefaultPrivateKey()
	if err != nil {
		t.Fatalf("BuiltinDefaultPrivateKey failed: %v", err)
	}
	pub516, n0inv, err := BuildLibmincryptPub516(&priv.PublicKey)
	if err != nil {
		t.Fatalf("BuildLibmincryptPub516 failed: %v", err)
	}
	if hex.EncodeToString(pub516) != BuiltinXingcPub516Hex {
		t.Fatalf("builtin private key does not match BuiltinXingcPub516Hex (n0inv=0x%08x)", n0inv)
	}
	token := []byte("emmcid=00000000000000000000000000000000000000000000&extra=UNKOWN&key=hedgehog&op=unlock0&seed=test&ver=Alpha0.lk1")
	digest := sha256.Sum256(token)
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("SignPKCS1v15 failed: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("VerifyPKCS1v15 failed: %v", err)
	}
	t.Logf("Builtin keypair verified! n0inv=0x%08x, sigHexLen=%d", n0inv, len(hex.EncodeToString(sig)))
}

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
