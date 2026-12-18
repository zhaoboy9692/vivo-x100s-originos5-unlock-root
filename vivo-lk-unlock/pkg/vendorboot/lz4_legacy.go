package vendorboot

/*
#cgo pkg-config: liblz4
#include <lz4.h>
#include <lz4hc.h>
*/
import "C"

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unsafe"
)

const (
	lz4LegacyMagic = 0x184c2102
	lz4BlockSize   = 8 * 1024 * 1024 // 8 MiB
	maxExpanded    = 256 * 1024 * 1024
)

type CodecFormat string

const (
	FormatRAW         CodecFormat = "RAW"
	FormatGZIP        CodecFormat = "GZIP"
	FormatLZ4Legacy   CodecFormat = "LZ4_LEGACY"
	FormatLZ4LegacyLG CodecFormat = "LZ4_LEGACY_LG"
)

// DecodeRamdisk 自动识别并解压 vendor_boot ramdisk fragment (支持 RAW / GZIP / LZ4_LEGACY)
func DecodeRamdisk(src []byte) ([]byte, CodecFormat, error) {
	if len(src) < 6 {
		return nil, "", errors.New("ramdisk fragment too short")
	}
	if bytes.HasPrefix(src, []byte("070701")) || bytes.HasPrefix(src, []byte("070702")) {
		cp := make([]byte, len(src))
		copy(cp, src)
		return cp, FormatRAW, nil
	}
	if src[0] == 0x1f && src[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(src))
		if err != nil {
			return nil, "", err
		}
		defer gr.Close()
		out, err := io.ReadAll(io.LimitReader(gr, maxExpanded+1))
		if err != nil {
			return nil, "", err
		}
		if len(out) > maxExpanded {
			return nil, "", errors.New("gzip expanded ramdisk exceeds 256 MiB")
		}
		return out, FormatGZIP, nil
	}
	if binary.LittleEndian.Uint32(src[0:4]) == lz4LegacyMagic {
		return decodeLZ4Legacy(src)
	}
	return nil, "", fmt.Errorf("unsupported ramdisk compression magic: %x", src[:8])
}

// EncodeRamdisk 按指定格式重压缩 ramdisk（LZ4_LEGACY 调用官方 liblz4 fast / HC level 3）
func EncodeRamdisk(plain []byte, format CodecFormat, highCompression bool) ([]byte, error) {
	switch format {
	case FormatRAW:
		cp := make([]byte, len(plain))
		copy(cp, plain)
		return cp, nil
	case FormatGZIP:
		var buf bytes.Buffer
		level := gzip.DefaultCompression
		if highCompression {
			level = gzip.BestCompression
		}
		gw, err := gzip.NewWriterLevel(&buf, level)
		if err != nil {
			return nil, err
		}
		if _, err := gw.Write(plain); err != nil {
			_ = gw.Close()
			return nil, err
		}
		if err := gw.Close(); err != nil {
			return nil, err
		}
		return buf.Bytes(), nil
	case FormatLZ4Legacy, FormatLZ4LegacyLG:
		return encodeLZ4Legacy(plain, format == FormatLZ4LegacyLG, highCompression)
	default:
		return nil, fmt.Errorf("unsupported encode format: %s", format)
	}
}

func decodeLZ4Legacy(src []byte) ([]byte, CodecFormat, error) {
	var out bytes.Buffer
	pos := 4
	isLG := false
	dstBlock := make([]byte, lz4BlockSize)

	for pos < len(src) {
		if len(src)-pos < 4 {
			return nil, "", errors.New("truncated LZ4 legacy block header")
		}
		blkLen := int(binary.LittleEndian.Uint32(src[pos : pos+4]))
		pos += 4
		if pos == len(src) && out.Len() > 0 && blkLen == out.Len() {
			isLG = true
			break
		}
		if blkLen <= 0 || blkLen > len(src)-pos {
			return nil, "", fmt.Errorf("invalid LZ4 legacy block size %d at offset %d", blkLen, pos-4)
		}
		blk := src[pos : pos+blkLen]
		pos += blkLen
		n := int(C.LZ4_decompress_safe(
			(*C.char)(unsafe.Pointer(&blk[0])),
			(*C.char)(unsafe.Pointer(&dstBlock[0])),
			C.int(len(blk)),
			C.int(len(dstBlock)),
		))
		if n < 0 {
			return nil, "", fmt.Errorf("liblz4 decompress failed (code=%d) at offset %d", n, pos-blkLen)
		}
		if out.Len()+n > maxExpanded {
			return nil, "", errors.New("LZ4 expanded ramdisk exceeds 256 MiB")
		}
		out.Write(dstBlock[:n])
	}
	if out.Len() == 0 {
		return nil, "", errors.New("empty LZ4 legacy stream")
	}
	if isLG {
		return out.Bytes(), FormatLZ4LegacyLG, nil
	}
	return out.Bytes(), FormatLZ4Legacy, nil
}

func encodeLZ4Legacy(plain []byte, lgTrailer bool, highComp bool) ([]byte, error) {
	var out bytes.Buffer
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], lz4LegacyMagic)
	out.Write(hdr[:])

	maxDst := int(C.LZ4_compressBound(C.int(lz4BlockSize)))
	dstBuf := make([]byte, maxDst)

	for off := 0; off < len(plain); off += lz4BlockSize {
		end := off + lz4BlockSize
		if end > len(plain) {
			end = len(plain)
		}
		chunk := plain[off:end]
		var n int
		if highComp {
			// 标准 LZ4 HC level 3 高压缩模式
			n = int(C.LZ4_compress_HC(
				(*C.char)(unsafe.Pointer(&chunk[0])),
				(*C.char)(unsafe.Pointer(&dstBuf[0])),
				C.int(len(chunk)),
				C.int(len(dstBuf)),
				C.int(3),
			))
		} else {
			n = int(C.LZ4_compress_default(
				(*C.char)(unsafe.Pointer(&chunk[0])),
				(*C.char)(unsafe.Pointer(&dstBuf[0])),
				C.int(len(chunk)),
				C.int(len(dstBuf)),
			))
		}
		if n <= 0 {
			return nil, fmt.Errorf("liblz4 compress failed (highComp=%v, srcLen=%d)", highComp, len(chunk))
		}
		binary.LittleEndian.PutUint32(hdr[:], uint32(n))
		out.Write(hdr[:])
		out.Write(dstBuf[:n])
	}
	if lgTrailer {
		binary.LittleEndian.PutUint32(hdr[:], uint32(len(plain)))
		out.Write(hdr[:])
	}
	return out.Bytes(), nil
}
