package vendorboot

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
)

const (
	vndrBootMagic = "VNDRBOOT"
	avbFooterSize = 64
)

type Fragment struct {
	Index  int
	Name   string
	Type   uint32
	Offset int
	Size   int
}

type AvbLayout struct {
	FooterOffset int
	VbmetaOffset int
	VbmetaSize   int
}

type Image struct {
	Raw                  []byte
	Version              uint32
	PageSize             int
	HeaderSize           int
	HeaderBlockLen       int
	RamdiskSize          int
	DtbOffset            int
	DtbBlockLen          int
	TableOffset          int
	TableSize            int
	TableEntryNum        int
	TableEntrySize       int
	TableBlockLen        int
	BootconfigOffset     int
	BootconfigSize       int
	BootconfigBlockLen   int
	PayloadEnd           int
	Fragments            []Fragment
	Avb                  *AvbLayout
}

type FragmentSummary struct {
	Index          int
	Name           string
	Format         CodecFormat
	OrigSize       int
	NewSize        int
	RemovedModules []string
	UpdatedIndexes []string
}

type PatchResult struct {
	Output           []byte
	Changed          bool
	InputSHA256      string
	OutputSHA256     string
	Version          uint32
	PageSize         int
	AvbPreserved     bool
	CompressionMode  string
	Fragments        []FragmentSummary
}

func alignPage(x, page int) int {
	return ((x + page - 1) / page) * page
}

func Parse(raw []byte) (*Image, error) {
	if len(raw) < 2112 || string(raw[:8]) != vndrBootMagic {
		return nil, errors.New("invalid vendor_boot magic (expected VNDRBOOT)")
	}
	ver := binary.LittleEndian.Uint32(raw[8:12])
	if ver != 3 && ver != 4 {
		return nil, fmt.Errorf("unsupported vendor_boot header version: %d", ver)
	}
	pageSize := int(binary.LittleEndian.Uint32(raw[12:16]))
	ramdiskSize := int(binary.LittleEndian.Uint32(raw[24:28]))
	headerSize := int(binary.LittleEndian.Uint32(raw[2096:2100]))
	dtbSize := int(binary.LittleEndian.Uint32(raw[2100:2104]))

	if pageSize <= 0 || (pageSize&(pageSize-1)) != 0 {
		return nil, fmt.Errorf("invalid page_size: %d", pageSize)
	}

	hdrBlk := alignPage(headerSize, pageSize)
	dtbOff := hdrBlk + alignPage(ramdiskSize, pageSize)
	dtbBlk := alignPage(dtbSize, pageSize)
	tblOff := dtbOff + dtbBlk

	img := &Image{
		Raw:            raw,
		Version:        ver,
		PageSize:       pageSize,
		HeaderSize:     headerSize,
		HeaderBlockLen: hdrBlk,
		RamdiskSize:    ramdiskSize,
		DtbOffset:      dtbOff,
		DtbBlockLen:    dtbBlk,
		TableOffset:    tblOff,
	}

	if ver == 4 {
		if len(raw) < 2128 {
			return nil, errors.New("truncated vendor_boot v4 header")
		}
		img.TableSize = int(binary.LittleEndian.Uint32(raw[2112:2116]))
		img.TableEntryNum = int(binary.LittleEndian.Uint32(raw[2116:2120]))
		img.TableEntrySize = int(binary.LittleEndian.Uint32(raw[2120:2124]))
		img.BootconfigSize = int(binary.LittleEndian.Uint32(raw[2124:2128]))
		img.TableBlockLen = alignPage(img.TableSize, pageSize)
		img.BootconfigOffset = tblOff + img.TableBlockLen
		img.BootconfigBlockLen = alignPage(img.BootconfigSize, pageSize)
		img.PayloadEnd = img.BootconfigOffset + img.BootconfigBlockLen

		if img.PayloadEnd > len(raw) {
			return nil, errors.New("vendor_boot v4 sections exceed image size")
		}
		for i := 0; i < img.TableEntryNum; i++ {
			eo := tblOff + i*img.TableEntrySize
			if eo+44 > len(raw) {
				return nil, errors.New("truncated vendor_ramdisk_table entry")
			}
			fSz := int(binary.LittleEndian.Uint32(raw[eo : eo+4]))
			fOff := int(binary.LittleEndian.Uint32(raw[eo+4 : eo+8]))
			fType := binary.LittleEndian.Uint32(raw[eo+8 : eo+12])
			fNameBytes := raw[eo+12 : eo+44]
			if z := bytes.IndexByte(fNameBytes, 0); z >= 0 {
				fNameBytes = fNameBytes[:z]
			}
			img.Fragments = append(img.Fragments, Fragment{
				Index:  i,
				Name:   string(fNameBytes),
				Type:   fType,
				Offset: fOff,
				Size:   fSz,
			})
		}
	} else {
		img.PayloadEnd = tblOff
		img.Fragments = []Fragment{{Index: 0, Name: "ramdisk", Offset: 0, Size: ramdiskSize}}
	}

	// 检测尾部 AVBf Footer
	if len(raw) >= avbFooterSize && string(raw[len(raw)-avbFooterSize:len(raw)-avbFooterSize+4]) == "AVBf" {
		fo := len(raw) - avbFooterSize
		vbmOff := int(binary.BigEndian.Uint64(raw[fo+20 : fo+28]))
		vbmSz := int(binary.BigEndian.Uint64(raw[fo+28 : fo+36]))
		if vbmOff >= img.PayloadEnd && vbmOff+vbmSz <= fo && string(raw[vbmOff:vbmOff+4]) == "AVB0" {
			img.Avb = &AvbLayout{
				FooterOffset: fo,
				VbmetaOffset: vbmOff,
				VbmetaSize:   vbmSz,
			}
		}
	}
	return img, nil
}

// CleanVendorBoot 解析 vendor_boot，删除 vr/vklp 等反 Root 模块及索引并重打包（保留原 AVB 元数据）
func CleanVendorBoot(raw []byte, targets []string, logFn func(string)) (*PatchResult, error) {
	if logFn == nil {
		logFn = func(string) {}
	}
	res, err := patchAttempt(raw, targets, false, logFn)
	if err != nil && errors.Is(err, errCapacityRetry) {
		logFn("[*] 快速 LZ4 压缩超出原分区空间，自动切换高压缩模式重试...")
		return patchAttempt(raw, targets, true, logFn)
	}
	return res, err
}

var errCapacityRetry = errors.New("capacity exceeded with fast lz4")

func patchAttempt(raw []byte, targets []string, highComp bool, logFn func(string)) (*PatchResult, error) {
	img, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	logFn(fmt.Sprintf("[*] 解析 vendor_boot v%d (page=%d, fragments=%d, avb=%v)", img.Version, img.PageSize, len(img.Fragments), img.Avb != nil))

	replacements := make(map[int][]byte)
	summaries := make([]FragmentSummary, 0, len(img.Fragments))
	usedLZ4 := false

	for _, f := range img.Fragments {
		if f.Size == 0 {
			summaries = append(summaries, FragmentSummary{Index: f.Index, Name: f.Name})
			continue
		}
		fSlice := raw[img.HeaderBlockLen+f.Offset : img.HeaderBlockLen+f.Offset+f.Size]
		plain, format, err := DecodeRamdisk(fSlice)
		if err != nil {
			return nil, fmt.Errorf("fragment[%d] (%s) decode failed: %w", f.Index, f.Name, err)
		}
		cleaned, crep, err := CleanCpioModules(plain, targets)
		if err != nil {
			return nil, fmt.Errorf("fragment[%d] (%s) clean failed: %w", f.Index, f.Name, err)
		}
		sum := FragmentSummary{
			Index:          f.Index,
			Name:           f.Name,
			Format:         format,
			OrigSize:       f.Size,
			NewSize:        f.Size,
			RemovedModules: crep.RemovedModules,
			UpdatedIndexes: crep.UpdatedIndexes,
		}
		if crep.Changed {
			if format == FormatLZ4Legacy || format == FormatLZ4LegacyLG {
				usedLZ4 = true
			}
			enc, err := EncodeRamdisk(cleaned, format, highComp)
			if err != nil {
				return nil, fmt.Errorf("fragment[%d] (%s) encode failed: %w", f.Index, f.Name, err)
			}
			// 压缩后立即回读校验 SHA-256
			verifyPlain, _, err := DecodeRamdisk(enc)
			if err != nil || !bytes.Equal(verifyPlain, cleaned) {
				return nil, fmt.Errorf("fragment[%d] (%s) round-trip verify mismatch", f.Index, f.Name)
			}
			replacements[f.Index] = enc
			sum.NewSize = len(enc)
			logFn(fmt.Sprintf("    [frag %d %q %s] 删除模块 %d 个 %v，更新索引 %d 个 (%d -> %d bytes)",
				f.Index, f.Name, format, len(crep.RemovedModules), crep.RemovedModules, len(crep.UpdatedIndexes), f.Size, len(enc)))
		} else {
			logFn(fmt.Sprintf("    [frag %d %q %s] 未发现目标模块，原样保留", f.Index, f.Name, format))
		}
		summaries = append(summaries, sum)
	}

	inHash := sha256.Sum256(raw)
	if len(replacements) == 0 {
		out := make([]byte, len(raw))
		copy(out, raw)
		return &PatchResult{
			Output:          out,
			Changed:         false,
			InputSHA256:     hex.EncodeToString(inHash[:]),
			OutputSHA256:    hex.EncodeToString(inHash[:]),
			Version:         img.Version,
			PageSize:        img.PageSize,
			AvbPreserved:    img.Avb != nil,
			CompressionMode: "unchanged",
			Fragments:       summaries,
		}, nil
	}

	// 按物理顺序重建 ramdisk 与后续区段
	ordered := make([]Fragment, len(img.Fragments))
	copy(ordered, img.Fragments)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Offset < ordered[j].Offset })

	newRamdiskSize := img.RamdiskSize
	for idx, enc := range replacements {
		newRamdiskSize += len(enc) - img.Fragments[idx].Size
	}
	newDtbOff := img.HeaderBlockLen + alignPage(newRamdiskSize, img.PageSize)
	newTblOff := newDtbOff + img.DtbBlockLen
	newBcOff := newTblOff + img.TableBlockLen
	newPayloadEnd := newBcOff + img.BootconfigBlockLen

	maxAllowed := len(raw)
	newVbmetaOff := -1
	if img.Avb != nil {
		newVbmetaOff = img.Avb.VbmetaOffset
		if newPayloadEnd > newVbmetaOff {
			newVbmetaOff = newPayloadEnd
		}
		if newVbmetaOff+img.Avb.VbmetaSize > img.Avb.FooterOffset {
			if usedLZ4 && !highComp {
				return nil, errCapacityRetry
			}
			return nil, fmt.Errorf("rebuilt vendor_boot exceeds AVB space (%d + %d > %d)", newVbmetaOff, img.Avb.VbmetaSize, img.Avb.FooterOffset)
		}
	} else if newPayloadEnd > maxAllowed {
		if usedLZ4 && !highComp {
			return nil, errCapacityRetry
		}
		return nil, fmt.Errorf("rebuilt vendor_boot (%d) exceeds original image size (%d)", newPayloadEnd, maxAllowed)
	}

	out := make([]byte, len(raw))
	copy(out[:img.HeaderBlockLen], raw[:img.HeaderBlockLen])
	binary.LittleEndian.PutUint32(out[24:28], uint32(newRamdiskSize))

	copy(out[newDtbOff:newDtbOff+img.DtbBlockLen], raw[img.DtbOffset:img.DtbOffset+img.DtbBlockLen])
	if img.TableBlockLen > 0 {
		copy(out[newTblOff:newTblOff+img.TableBlockLen], raw[img.TableOffset:img.TableOffset+img.TableBlockLen])
	}
	if img.BootconfigBlockLen > 0 {
		copy(out[newBcOff:newBcOff+img.BootconfigBlockLen], raw[img.BootconfigOffset:img.BootconfigOffset+img.BootconfigBlockLen])
	}

	srcCursor, dstCursor := 0, 0
	for _, f := range ordered {
		gap := f.Offset - srcCursor
		if gap > 0 {
			copy(out[img.HeaderBlockLen+dstCursor:img.HeaderBlockLen+dstCursor+gap], raw[img.HeaderBlockLen+srcCursor:img.HeaderBlockLen+srcCursor+gap])
			dstCursor += gap
		}
		var newLen int
		if enc, ok := replacements[f.Index]; ok {
			copy(out[img.HeaderBlockLen+dstCursor:img.HeaderBlockLen+dstCursor+len(enc)], enc)
			newLen = len(enc)
		} else {
			copy(out[img.HeaderBlockLen+dstCursor:img.HeaderBlockLen+dstCursor+f.Size], raw[img.HeaderBlockLen+f.Offset:img.HeaderBlockLen+f.Offset+f.Size])
			newLen = f.Size
		}
		if img.Version == 4 && img.TableBlockLen > 0 {
			eo := newTblOff + f.Index*img.TableEntrySize
			binary.LittleEndian.PutUint32(out[eo:eo+4], uint32(newLen))
			binary.LittleEndian.PutUint32(out[eo+4:eo+8], uint32(dstCursor))
		}
		dstCursor += newLen
		srcCursor = f.Offset + f.Size
	}
	if rem := img.RamdiskSize - srcCursor; rem > 0 {
		copy(out[img.HeaderBlockLen+dstCursor:img.HeaderBlockLen+dstCursor+rem], raw[img.HeaderBlockLen+srcCursor:img.HeaderBlockLen+srcCursor+rem])
	}

	if img.Avb != nil {
		copy(out[newVbmetaOff:newVbmetaOff+img.Avb.VbmetaSize], raw[img.Avb.VbmetaOffset:img.Avb.VbmetaOffset+img.Avb.VbmetaSize])
		copy(out[img.Avb.FooterOffset:img.Avb.FooterOffset+avbFooterSize], raw[img.Avb.FooterOffset:img.Avb.FooterOffset+avbFooterSize])
		binary.BigEndian.PutUint64(out[img.Avb.FooterOffset+12:img.Avb.FooterOffset+20], uint64(newPayloadEnd))
		if newVbmetaOff != img.Avb.VbmetaOffset {
			binary.BigEndian.PutUint64(out[img.Avb.FooterOffset+20:img.Avb.FooterOffset+28], uint64(newVbmetaOff))
		}
	}

	// 二次解析整包回读校验
	if _, err := Parse(out); err != nil {
		return nil, fmt.Errorf("post-rebuild parse verification failed: %w", err)
	}

	outHash := sha256.Sum256(out)
	mode := "original-format"
	if usedLZ4 {
		if highComp {
			mode = "lz4-hc"
		} else {
			mode = "lz4-fast"
		}
	}
	return &PatchResult{
		Output:          out,
		Changed:         true,
		InputSHA256:     hex.EncodeToString(inHash[:]),
		OutputSHA256:    hex.EncodeToString(outHash[:]),
		Version:         img.Version,
		PageSize:        img.PageSize,
		AvbPreserved:    img.Avb != nil,
		CompressionMode: mode,
		Fragments:       summaries,
	}, nil
}
