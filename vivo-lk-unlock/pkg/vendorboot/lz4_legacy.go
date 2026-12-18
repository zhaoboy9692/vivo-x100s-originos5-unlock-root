package vendorboot

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/pierrec/lz4/v4"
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

// EncodeRamdisk 按指定格式重压缩 ramdisk（LZ4_LEGACY 使用纯 Go pierrec/lz4/v4，支持全平台静态编译）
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
		n, err := lz4.UncompressBlock(blk, dstBlock)
		if err != nil {
			return nil, "", fmt.Errorf("lz4 decompress failed at offset %d: %w", pos-blkLen, err)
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

	dstBuf := make([]byte, lz4.CompressBlockBound(lz4BlockSize))
	var cFast lz4.Compressor
	cHC := lz4.CompressorHC{Level: lz4.Level3}

	for off := 0; off < len(plain); off += lz4BlockSize {
		end := off + lz4BlockSize
		if end > len(plain) {
			end = len(plain)
		}
		chunk := plain[off:end]
		var (
			n   int
			err error
		)
		if highComp {
			n, err = cHC.CompressBlock(chunk, dstBuf)
		} else {
			n, err = cFast.CompressBlock(chunk, dstBuf)
		}
		if err != nil {
			return nil, fmt.Errorf("lz4 compress failed (highComp=%v, srcLen=%d): %w", highComp, len(chunk), err)
		}
		if n == 0 {
			// 极少数完全不可压缩块：以纯字面量 LZ4 block 封装
			n = encodeUncompressedLZ4Block(chunk, dstBuf)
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

func encodeUncompressedLZ4Block(src, dst []byte) int {
	litLen := len(src)
	pos := 0
	if litLen >= 15 {
		dst[pos] = 0xF0
		pos++
		rem := litLen - 15
		for rem >= 255 {
			dst[pos] = 255
			pos++
			rem -= 255
		}
		dst[pos] = byte(rem)
		pos++
	} else {
		dst[pos] = byte(litLen << 4)
		pos++
	}
	pos += copy(dst[pos:], src)
	return pos
}
