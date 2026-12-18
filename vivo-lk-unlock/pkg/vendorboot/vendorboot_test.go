package vendorboot

import (
	"bytes"
	"os"
	"testing"
)

func TestLZ4LegacyRoundTrip(t *testing.T) {
	// 构造含重复模式与不可压缩段的测试载荷
	var src bytes.Buffer
	for i := 0; i < 4096; i++ {
		src.WriteString("lib/modules/vr.ko: kernel/drivers/misc/vivo_root_check.ko\n")
	}
	for i := 0; i < 65536; i++ {
		src.WriteByte(byte((i*31 + 17) ^ (i >> 5)))
	}
	orig := src.Bytes()

	for _, hc := range []bool{false, true} {
		enc, err := EncodeRamdisk(orig, FormatLZ4Legacy, hc)
		if err != nil {
			t.Fatalf("EncodeRamdisk(hc=%v) failed: %v", hc, err)
		}
		dec, fmtGot, err := DecodeRamdisk(enc)
		if err != nil {
			t.Fatalf("DecodeRamdisk(hc=%v) failed: %v", hc, err)
		}
		if fmtGot != FormatLZ4Legacy {
			t.Fatalf("format mismatch: got %v, want %v", fmtGot, FormatLZ4Legacy)
		}
		if !bytes.Equal(dec, orig) {
			t.Fatalf("round-trip mismatch (hc=%v): got %d bytes, want %d bytes", hc, len(dec), len(orig))
		}
		t.Logf("LZ4_LEGACY hc=%v: %d -> %d bytes (%.1f%%)", hc, len(orig), len(enc), float64(len(enc))*100/float64(len(orig)))
	}
}

func TestCleanRealX100sVendorBoot(t *testing.T) {
	sample := os.Getenv("TEST_VENDOR_BOOT")
	if sample == "" {
		t.Skip("set TEST_VENDOR_BOOT=/path/to/vendor_boot.img to run real image test")
	}
	raw, err := os.ReadFile(sample)
	if err != nil {
		t.Skipf("sample vendor_boot.img not found at %s: %v", sample, err)
	}

	res, err := CleanVendorBoot(raw, []string{"vr", "vklp"}, func(s string) {
		t.Log(s)
	})
	if err != nil {
		t.Fatalf("CleanVendorBoot failed: %v", err)
	}
	if !res.Changed {
		t.Fatalf("expected Changed=true on stock 15.1.21.3 vendor_boot.img")
	}
	if len(res.Output) != len(raw) {
		t.Fatalf("output size mismatch: got %d, want %d", len(res.Output), len(raw))
	}
	if !res.AvbPreserved {
		t.Fatalf("expected AvbPreserved=true")
	}

	totalRemoved := 0
	for _, f := range res.Fragments {
		totalRemoved += len(f.RemovedModules)
		t.Logf("frag[%d] name=%q fmt=%s size=%d->%d removed=%v updated=%v",
			f.Index, f.Name, f.Format, f.OrigSize, f.NewSize, f.RemovedModules, f.UpdatedIndexes)
	}
	if totalRemoved == 0 {
		t.Fatalf("expected at least 1 removed module (vr.ko)")
	}

	// 二次运行验证幂等性（确认无任何 vr/vklp 残留）
	res2, err := CleanVendorBoot(res.Output, []string{"vr", "vklp"}, nil)
	if err != nil {
		t.Fatalf("second-pass CleanVendorBoot failed: %v", err)
	}
	if res2.Changed {
		t.Fatalf("expected idempotent second pass (Changed=false), got Changed=true")
	}
}
