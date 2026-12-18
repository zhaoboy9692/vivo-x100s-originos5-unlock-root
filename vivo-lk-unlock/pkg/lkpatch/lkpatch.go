package lkpatch

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

const (
	MkimgMagic = 0x58881688
	HeaderSize = 512
	AlignBytes = 16
	PubBlobLen = 516 // n0inv(4B) + n(256B) + rr(256B)
)

// 原厂 vivo LK 中 hedgehog RSA-2048 公钥头部特征 (bits=0x800, n0inv=0x9cf77453)
var origHedgehogPrefix = []byte{0x00, 0x00, 0x08, 0x00, 0x9c, 0xf7, 0x74, 0x53}

// BuiltinXingcPub516Hex 为 Xingc Unlock 配套的 516 字节 RSA-2048 libmincrypt 公钥 (n0inv + n + rr)
const BuiltinXingcPub516Hex = "5ed194d1897406699929f6b51a653d9c6c7ae8c86790c4db4c731fa04d296a152e33441e5da508035ef7504647d68d8f27dfeafa9cc87c1b9e4f96477715effc54bff6d9f266b7e725e68261bac2612ed7782792647bcef575102dfe52a0463dfa4aebae914c85b729ae628d67b8b0b09efbd69acdc4f3c12da64341dbe8fb7299298be365c163ec8069f5906ca398d26170772dd937c8e88878ddd59cb36dbae7922c6a0757b63760a07310b70c2499c40c906503d5c400601bfc63dc849084ba272b66dbb6ed5757279c5fde9b1d34bc259d040343a1c1668514fce19b9e5399e0f37ec928d44d92e8fc1eda5349c321ead4323f9bcc5087394c44f9548a21f494bbcf2232d405f71492ab560d01f3f4150fa005d7edbec3f96b27bffaf7199fdd093f21dc83a12b4581e5994ce2ce55981bfb1c876eb02aac4e433e5315454c1087c0efe2fa0f395d30fdbcd7b149982e1ac7b1363d5bba257f6bcccdd7e6e86a4aff2ce3a3d499e3fa01a37efff86c9a34688271ddde4fb8c0cb8204c4df0b081ad6e50b48cf1f88548cb959d6e972592a4c4413665588afdbe43f3f337afbc39ee2c80496f1a3523d6b181a26fb9ec176a566abdaa355f04f43679272690492a450b9b2cb18f1235820b1da3691df031c21a2ba409ff0dda30f0ea21d5d71bdd19b7b2b328fdd58883c7c81e0271434dea2845163b84b36e05f447c91b31b20ce3c"

// MkimgPart 描述一个 MTK LK 容器中的子分区
type MkimgPart struct {
	Offset uint64
	Name   string
	Header []byte // 512 bytes
	Data   []byte
}

// PatchInfo 记录修补过程的关键摘要信息
type PatchInfo struct {
	OrigUsedBytes    int
	PatchedUsedBytes int
	OrigCert2Len     int
	PatchedCert2Len  int
	CmdName          string
	PubKeySHA256     string
	N0InvHex         string
	LkHdrSHA256      string
	LkPayloadSHA256  string
	OutputSHA256     string
}

// BuildLibmincryptPub516 将 RSA-2048 公钥 (e=65537) 编码为 Android libmincrypt 516 字节格式:
// n0inv (4B big-endian) + n (256B big-endian) + rr (256B big-endian)
func BuildLibmincryptPub516(pub *rsa.PublicKey) ([]byte, uint32, error) {
	if pub == nil || pub.N == nil {
		return nil, 0, errors.New("nil RSA public key")
	}
	if pub.N.BitLen() != 2048 {
		return nil, 0, fmt.Errorf("expected RSA-2048 key, got %d-bit", pub.N.BitLen())
	}
	if pub.E != 65537 {
		return nil, 0, fmt.Errorf("LK hardcodes exponent e=65537, got %d", pub.E)
	}

	// n0inv = (-n^-1) mod 2^32
	two32 := new(big.Int).Lsh(big.NewInt(1), 32)
	nMod32 := new(big.Int).Mod(pub.N, two32)
	inv := new(big.Int).ModInverse(nMod32, two32)
	if inv == nil {
		return nil, 0, errors.New("modulus N is not odd; cannot compute ModInverse")
	}
	n0invBig := new(big.Int).Sub(two32, inv)
	n0invBig.Mod(n0invBig, two32)
	n0inv := uint32(n0invBig.Uint64())

	// rr = (2^2048)^2 mod n = 2^4096 mod n
	two4096 := new(big.Int).Lsh(big.NewInt(1), 4096)
	rr := new(big.Int).Mod(two4096, pub.N)

	out := make([]byte, PubBlobLen)
	binary.BigEndian.PutUint32(out[0:4], n0inv)

	nBytes := pub.N.Bytes()
	if len(nBytes) > 256 {
		return nil, 0, fmt.Errorf("modulus too large: %d bytes", len(nBytes))
	}
	copy(out[4+(256-len(nBytes)):260], nBytes)

	rrBytes := rr.Bytes()
	if len(rrBytes) > 256 {
		return nil, 0, fmt.Errorf("rr too large: %d bytes", len(rrBytes))
	}
	copy(out[260+(256-len(rrBytes)):516], rrBytes)

	return out, n0inv, nil
}

// ParseMkimg 按 16 字节对齐解析 MTK LK 镜像全部分区
func ParseMkimg(img []byte) ([]MkimgPart, int, error) {
	var parts []MkimgPart
	off := 0
	for off+HeaderSize <= len(img) {
		magic := binary.LittleEndian.Uint32(img[off : off+4])
		if magic != MkimgMagic {
			break
		}
		dsize := int(binary.LittleEndian.Uint32(img[off+4 : off+8]))
		if dsize < 0 || off+HeaderSize+dsize > len(img) {
			return nil, 0, fmt.Errorf("invalid partition dsize %d at offset 0x%x", dsize, off)
		}
		rawName := img[off+8 : off+40]
		if idx := bytes.IndexByte(rawName, 0); idx >= 0 {
			rawName = rawName[:idx]
		}
		hdr := make([]byte, HeaderSize)
		copy(hdr, img[off:off+HeaderSize])
		data := make([]byte, dsize)
		copy(data, img[off+HeaderSize:off+HeaderSize+dsize])

		parts = append(parts, MkimgPart{
			Offset: uint64(off),
			Name:   string(rawName),
			Header: hdr,
			Data:   data,
		})

		pad := (AlignBytes - (dsize % AlignBytes)) % AlignBytes
		off += HeaderSize + dsize + pad
	}
	if len(parts) == 0 {
		return nil, 0, errors.New("no MKIMG partitions found (missing magic 0x58881688)")
	}
	return parts, off, nil
}

// BuildCert2Override 构造 90 字节 ASN.1 [0] EXPLICIT cert2 override:
// a0 58
//   06 07 60 86 76 93 16 02 04  03 21 00 <SHA256(lk_hdr[0:512])>
//   06 07 60 86 76 93 16 02 01  03 21 00 <SHA256(lk_payload)>
func BuildCert2Override(lkHdr, lkPayload []byte) ([]byte, [32]byte, [32]byte) {
	hdrHash := sha256.Sum256(lkHdr[:HeaderSize])
	payHash := sha256.Sum256(lkPayload)

	var buf bytes.Buffer
	buf.Write([]byte{0xa0, 0x58})
	// OID 2.16.886.2454.2.4 + BIT STRING(33B: 0x00 + 32B sha256)
	buf.Write([]byte{0x06, 0x07, 0x60, 0x86, 0x76, 0x93, 0x16, 0x02, 0x04, 0x03, 0x21, 0x00})
	buf.Write(hdrHash[:])
	// OID 2.16.886.2454.2.1 + BIT STRING(33B: 0x00 + 32B sha256)
	buf.Write([]byte{0x06, 0x07, 0x60, 0x86, 0x76, 0x93, 0x16, 0x02, 0x01, 0x03, 0x21, 0x00})
	buf.Write(payHash[:])
	return buf.Bytes(), hdrHash, payHash
}

// PatchLKBuiltinXingc 直接使用内置 Xingc RSA-2048 公钥与 "xingc" 命令名修补原厂 LK 镜像（无需外部私钥文件）
func PatchLKBuiltinXingc(orig []byte) ([]byte, *PatchInfo, error) {
	pub516, err := hex.DecodeString(BuiltinXingcPub516Hex)
	if err != nil {
		return nil, nil, err
	}
	return PatchLKWithPub516(orig, pub516, "xingc")
}

// PatchLK 修补原版 LK 镜像：替换 hedgehog 公钥、(可选)重命名 veify 命令，并插入 cert2 override。
func PatchLK(orig []byte, pub *rsa.PublicKey, cmdName string) ([]byte, *PatchInfo, error) {
	pub516, _, err := BuildLibmincryptPub516(pub)
	if err != nil {
		return nil, nil, err
	}
	return PatchLKWithPub516(orig, pub516, cmdName)
}

// PatchLKWithPub516 使用已编码的 516 字节 libmincrypt 公钥修补原版 LK 镜像
func PatchLKWithPub516(orig []byte, pub516 []byte, cmdName string) ([]byte, *PatchInfo, error) {
	if cmdName == "" {
		cmdName = "xingc"
	}
	if len(cmdName) != 5 {
		return nil, nil, fmt.Errorf("command name %q must be exactly 5 ASCII bytes (e.g. 'xingc' or 'veify')", cmdName)
	}
	if len(pub516) != PubBlobLen {
		return nil, nil, fmt.Errorf("pub516 must be %d bytes, got %d", PubBlobLen, len(pub516))
	}
	n0inv := binary.BigEndian.Uint32(pub516[0:4])

	parts, origUsed, err := ParseMkimg(orig)
	if err != nil {
		return nil, nil, err
	}

	var lkHdr, lkPayload []byte
	patchedFirstCert2 := false
	origCert2Len := 0
	patchedCert2Len := 0
	var hdrHash, payHash [32]byte

	var rebuilt bytes.Buffer
	for i := range parts {
		p := &parts[i]
		if p.Name == "lk" {
			// 1. 可选重命名 Fastboot 解锁命令 "veify" -> cmdName
			if cmdName != "veify" {
				idx0 := bytes.Index(p.Data, []byte("\x00veify\x00"))
				if idx0 < 0 {
					return nil, nil, errors.New("cannot locate '\\x00veify\\x00' in lk payload")
				}
				copy(p.Data[idx0+1:idx0+6], []byte(cmdName))

				idx1 := bytes.Index(p.Data, []byte("s veify "))
				if idx1 < 0 {
					return nil, nil, errors.New("cannot locate 's veify ' log marker in lk payload")
				}
				copy(p.Data[idx1+2:idx1+7], []byte(cmdName))
			}

			// 2. 替换 hedgehog RSA-2048 516 字节公钥
			idx2 := bytes.Index(p.Data, origHedgehogPrefix)
			if idx2 < 0 || idx2+4+PubBlobLen > len(p.Data) {
				return nil, nil, errors.New("cannot locate original hedgehog RSA-2048 public key in lk payload")
			}
			copy(p.Data[idx2+4:idx2+4+PubBlobLen], pub516)

			lkHdr = p.Header
			lkPayload = p.Data
		} else if p.Name == "cert2" && lkHdr != nil && !patchedFirstCert2 {
			origCert2Len = len(p.Data)
			var override []byte
			override, hdrHash, payHash = BuildCert2Override(lkHdr, lkPayload)
			newData := make([]byte, len(override)+len(p.Data))
			copy(newData, override)
			copy(newData[len(override):], p.Data)
			p.Data = newData
			binary.LittleEndian.PutUint32(p.Header[4:8], uint32(len(p.Data)))
			patchedCert2Len = len(p.Data)
			patchedFirstCert2 = true
		}

		rebuilt.Write(p.Header)
		rebuilt.Write(p.Data)
		pad := (AlignBytes - (len(p.Data) % AlignBytes)) % AlignBytes
		if pad > 0 {
			rebuilt.Write(make([]byte, pad))
		}
	}

	if lkHdr == nil || !patchedFirstCert2 {
		return nil, nil, errors.New("lk or lk cert2 partition missing in input image")
	}

	patchedUsed := rebuilt.Len()
	if patchedUsed > len(orig) {
		return nil, nil, fmt.Errorf("patched used size (%d) exceeds original image size (%d)", patchedUsed, len(orig))
	}
	// 保留原始镜像末尾零填充/尾部字节
	if patchedUsed < len(orig) {
		rebuilt.Write(orig[patchedUsed:])
	}

	outBytes := rebuilt.Bytes()
	outHash := sha256.Sum256(outBytes)
	pubHash := sha256.Sum256(pub516)

	return outBytes, &PatchInfo{
		OrigUsedBytes:    origUsed,
		PatchedUsedBytes: patchedUsed,
		OrigCert2Len:     origCert2Len,
		PatchedCert2Len:  patchedCert2Len,
		CmdName:          cmdName,
		PubKeySHA256:     hex.EncodeToString(pubHash[:]),
		N0InvHex:         fmt.Sprintf("0x%08x", n0inv),
		LkHdrSHA256:      hex.EncodeToString(hdrHash[:]),
		LkPayloadSHA256:  hex.EncodeToString(payHash[:]),
		OutputSHA256:     hex.EncodeToString(outHash[:]),
	}, nil
}
