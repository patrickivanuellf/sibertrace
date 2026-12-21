package apk

import (
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf16"
)

// Konstanta chunk AXML (Android binary XML).
const (
	axmlTypeStringPool = 0x0001
	axmlTypeXMLStart   = 0x0102
	axmlTypeXMLEnd     = 0x0103
	axmlTypeResMap     = 0x0180
	axmlFlagUTF8       = 1 << 8
	axmlTypeXMLFile    = 0x0003
	axmlValueString    = 0x03
	axmlMaxStrings     = 1 << 20
)

var errAXML = errors.New("AndroidManifest biner (AXML) tidak valid")

// ParseManifestPermissions membaca nama izin dari elemen <uses-permission> pada AXML.
// Hanya atribut android:name yang diambil. Hasilnya tanpa duplikat, sesuai urutan kemunculan.
func ParseManifestPermissions(b []byte) ([]string, error) {
	if len(b) < 8 || binary.LittleEndian.Uint16(b[0:2]) != axmlTypeXMLFile {
		return nil, errAXML
	}
	fileSize := int(binary.LittleEndian.Uint32(b[4:8]))
	if fileSize > len(b) {
		fileSize = len(b)
	}
	b = b[:fileSize]

	var strs []string
	var perms []string
	seen := make(map[string]bool)
	off := int(binary.LittleEndian.Uint16(b[2:4]))

	for off+8 <= len(b) {
		typ := binary.LittleEndian.Uint16(b[off : off+2])
		size := int(binary.LittleEndian.Uint32(b[off+4 : off+8]))
		if size < 8 || off+size > len(b) {
			return nil, fmt.Errorf("%w: chunk di offset %d tidak valid", errAXML, off)
		}
		chunk := b[off : off+size]

		switch typ {
		case axmlTypeStringPool:
			s, err := parseStringPool(chunk)
			if err != nil {
				return nil, err
			}
			strs = s
		case axmlTypeXMLStart:
			name, attrs, err := parseStartElement(chunk)
			if err != nil {
				return nil, err
			}
			if name >= 0 && name < len(strs) && strs[name] == "uses-permission" {
				for _, a := range attrs {
					if a.name >= 0 && a.name < len(strs) && strs[a.name] == "name" &&
						a.value >= 0 && a.value < len(strs) {
						p := strs[a.value]
						if p != "" && !seen[p] {
							seen[p] = true
							perms = append(perms, p)
						}
					}
				}
			}
		}
		off += size
	}
	return perms, nil
}

type axmlAttr struct {
	name  int
	value int
}

// parseStringPool membaca string pool (UTF-8 atau UTF-16LE).
func parseStringPool(chunk []byte) ([]string, error) {
	if len(chunk) < 28 {
		return nil, errAXML
	}
	count := int(binary.LittleEndian.Uint32(chunk[8:12]))
	flags := binary.LittleEndian.Uint32(chunk[16:20])
	strStart := int(binary.LittleEndian.Uint32(chunk[20:24]))
	if count < 0 || count > axmlMaxStrings || 28+4*count > len(chunk) {
		return nil, errAXML
	}
	utf8Mode := flags&axmlFlagUTF8 != 0

	out := make([]string, count)
	for i := 0; i < count; i++ {
		off := int(binary.LittleEndian.Uint32(chunk[28+4*i : 32+4*i]))
		pos := strStart + off
		if pos < 0 || pos >= len(chunk) {
			return nil, errAXML
		}
		if utf8Mode {
			s, err := readUTF8Str(chunk, pos)
			if err != nil {
				return nil, err
			}
			out[i] = s
		} else {
			s, err := readUTF16Str(chunk, pos)
			if err != nil {
				return nil, err
			}
			out[i] = s
		}
	}
	return out, nil
}

// readUTF8Str membaca string UTF-8 dengan panjang dalam karakter lalu byte (format AXML).
func readUTF8Str(chunk []byte, pos int) (string, error) {
	_, pos, err := readLen8(chunk, pos)
	if err != nil {
		return "", err
	}
	n, pos, err := readLen8(chunk, pos)
	if err != nil {
		return "", err
	}
	if pos+n > len(chunk) {
		return "", errAXML
	}
	return string(chunk[pos : pos+n]), nil
}

func readLen8(chunk []byte, pos int) (int, int, error) {
	if pos >= len(chunk) {
		return 0, 0, errAXML
	}
	n := int(chunk[pos])
	pos++
	if n&0x80 != 0 {
		if pos >= len(chunk) {
			return 0, 0, errAXML
		}
		n = (n&0x7f)<<8 | int(chunk[pos])
		pos++
	}
	return n, pos, nil
}

// readUTF16Str membaca string UTF-16LE dengan panjang dalam unit 16-bit.
func readUTF16Str(chunk []byte, pos int) (string, error) {
	if pos+2 > len(chunk) {
		return "", errAXML
	}
	n := int(binary.LittleEndian.Uint16(chunk[pos : pos+2]))
	pos += 2
	if n&0x8000 != 0 {
		if pos+2 > len(chunk) {
			return "", errAXML
		}
		n = (n&0x7fff)<<16 | int(binary.LittleEndian.Uint16(chunk[pos:pos+2]))
		pos += 2
	}
	if pos+2*n > len(chunk) {
		return "", errAXML
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(chunk[pos+2*i:])
	}
	return string(utf16.Decode(u)), nil
}

// parseStartElement membaca nama elemen dan atribut dari chunk XML_START_ELEMENT.
func parseStartElement(chunk []byte) (int, []axmlAttr, error) {
	if len(chunk) < 36 {
		return -1, nil, errAXML
	}
	name := int(int32(binary.LittleEndian.Uint32(chunk[20:24])))
	attrStart := int(binary.LittleEndian.Uint16(chunk[24:26]))
	attrSize := int(binary.LittleEndian.Uint16(chunk[26:28]))
	attrCount := int(binary.LittleEndian.Uint16(chunk[28:30]))
	if attrSize < 20 {
		return name, nil, nil
	}
	var attrs []axmlAttr
	base := 16 + attrStart
	for i := 0; i < attrCount; i++ {
		off := base + i*attrSize
		if off+20 > len(chunk) {
			return name, attrs, errAXML
		}
		a := chunk[off : off+20]
		attrs = append(attrs, axmlAttr{
			name:  int(int32(binary.LittleEndian.Uint32(a[4:8]))),
			value: int(int32(binary.LittleEndian.Uint32(a[8:12]))),
		})
	}
	return name, attrs, nil
}
