package vendorboot

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const cpioHeaderSize = 110

type CpioEntry struct {
	Path           string
	NormalizedPath string
	Mode           uint32
	HasChecksum    bool
	Data           []byte
	origRecord     []byte
	origData       []byte
	dataRelOffset  int
}

func (e *CpioEntry) IsRegularFile() bool {
	return (e.Mode & 0170000) == 0100000
}

type CpioArchive struct {
	Entries []*CpioEntry
	Trailer []byte
}

func align4(n int) int {
	return (n + 3) &^ 3
}

func parseHex32(b []byte) (uint32, error) {
	v, err := strconv.ParseUint(string(b), 16, 32)
	return uint32(v), err
}

func writeHex32(dst []byte, v uint32) {
	const hexChars = "0123456789abcdef"
	for i := 7; i >= 0; i-- {
		dst[i] = hexChars[v&0xf]
		v >>= 4
	}
}

func cpioChecksum(data []byte) uint32 {
	var sum uint32
	for _, b := range data {
		sum += uint32(b)
	}
	return sum
}

func normalizeCpioPath(p string) string {
	s := strings.TrimPrefix(p, "/")
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.TrimSuffix(s, "/")
	if s == "" {
		return "."
	}
	return s
}

func ParseCpio(raw []byte) (*CpioArchive, error) {
	arc := &CpioArchive{}
	pos := 0
	for pos+cpioHeaderSize <= len(raw) {
		magic := string(raw[pos : pos+6])
		if magic != "070701" && magic != "070702" {
			return nil, fmt.Errorf("invalid CPIO magic %q at offset 0x%x", magic, pos)
		}
		hasCRC := magic == "070702"
		mode, err := parseHex32(raw[pos+14 : pos+22])
		if err != nil {
			return nil, err
		}
		filesize, err := parseHex32(raw[pos+54 : pos+62])
		if err != nil {
			return nil, err
		}
		namesize, err := parseHex32(raw[pos+94 : pos+102])
		if err != nil {
			return nil, err
		}
		if namesize == 0 || pos+cpioHeaderSize+int(namesize) > len(raw) {
			return nil, fmt.Errorf("invalid CPIO namesize %d at offset 0x%x", namesize, pos)
		}
		nameBytes := raw[pos+cpioHeaderSize : pos+cpioHeaderSize+int(namesize)]
		name := strings.TrimRight(string(nameBytes), "\x00")
		dataStart := pos + align4(cpioHeaderSize+int(namesize))
		dataEnd := dataStart + int(filesize)
		recordEnd := dataStart + align4(int(filesize))
		if recordEnd > len(raw) {
			return nil, fmt.Errorf("truncated CPIO entry %q at offset 0x%x", name, pos)
		}

		if name == "TRAILER!!!" {
			arc.Trailer = make([]byte, len(raw)-pos)
			copy(arc.Trailer, raw[pos:])
			return arc, nil
		}

		entryData := raw[dataStart:dataEnd]
		arc.Entries = append(arc.Entries, &CpioEntry{
			Path:           name,
			NormalizedPath: normalizeCpioPath(name),
			Mode:           mode,
			HasChecksum:    hasCRC,
			Data:           entryData,
			origRecord:     raw[pos:recordEnd],
			origData:       entryData,
			dataRelOffset:  dataStart - pos,
		})
		pos = recordEnd
	}
	return nil, errors.New("CPIO archive missing TRAILER!!!")
}

func (a *CpioArchive) Marshal() []byte {
	var out bytes.Buffer
	for _, e := range a.Entries {
		if bytes.Equal(e.Data, e.origData) {
			out.Write(e.origRecord)
			continue
		}
		hdrAndName := make([]byte, e.dataRelOffset)
		copy(hdrAndName, e.origRecord[:e.dataRelOffset])
		writeHex32(hdrAndName[54:62], uint32(len(e.Data)))
		var crc uint32
		if e.HasChecksum {
			crc = cpioChecksum(e.Data)
		}
		writeHex32(hdrAndName[102:110], crc)
		out.Write(hdrAndName)
		out.Write(e.Data)
		if pad := align4(len(e.Data)) - len(e.Data); pad > 0 {
			out.Write(make([]byte, pad))
		}
	}
	out.Write(a.Trailer)
	return out.Bytes()
}
