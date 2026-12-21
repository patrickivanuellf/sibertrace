package apk

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Offset header DEX (format dex 035/036/037/038/039).
const (
	dexMagic        = "dex\n"
	dexHeaderSize   = 0x70
	dexMaxIDs       = 1 << 20
	dexMaxStringLen = 1 << 16
)

var errDEX = errors.New("classes.dex tidak valid")

// DEXInfo berisi hasil parsing struktural: nama referensi yang dipanggil dan string pool.
type DEXInfo struct {
	Strings []string
	// MethodRefs berisi "Kelas.metode" untuk setiap method_id, misalnya
	// "Landroid/telephony/SmsManager;.sendTextMessage".
	MethodRefs []string
}

// ParseDEX membaca string_ids, type_ids, dan method_ids dari berkas DEX.
// Bytecode tidak dijalankan atau ditafsirkan.
func ParseDEX(b []byte) (*DEXInfo, error) {
	if len(b) < dexHeaderSize || string(b[0:4]) != dexMagic {
		return nil, errDEX
	}
	u32 := func(off int) (int, error) {
		if off < 0 || off+4 > len(b) {
			return 0, errDEX
		}
		return int(binary.LittleEndian.Uint32(b[off : off+4])), nil
	}

	strSize, err := u32(0x38)
	if err != nil {
		return nil, err
	}
	strOff, err := u32(0x3C)
	if err != nil {
		return nil, err
	}
	typeSize, err := u32(0x40)
	if err != nil {
		return nil, err
	}
	typeOff, err := u32(0x44)
	if err != nil {
		return nil, err
	}
	methodSize, err := u32(0x58)
	if err != nil {
		return nil, err
	}
	methodOff, err := u32(0x5C)
	if err != nil {
		return nil, err
	}
	if strSize > dexMaxIDs || typeSize > dexMaxIDs || methodSize > dexMaxIDs {
		return nil, fmt.Errorf("%w: jumlah id melebihi batas", errDEX)
	}

	strs := make([]string, strSize)
	for i := 0; i < strSize; i++ {
		dataOff, err := u32(strOff + 4*i)
		if err != nil {
			return nil, err
		}
		s, err := readMUTF8(b, dataOff)
		if err != nil {
			return nil, err
		}
		strs[i] = s
	}

	types := make([]int, typeSize)
	for i := 0; i < typeSize; i++ {
		idx, err := u32(typeOff + 4*i)
		if err != nil {
			return nil, err
		}
		types[i] = idx
	}

	// method_id_item: class_idx (u16), proto_idx (u16), name_idx (u32).
	info := &DEXInfo{Strings: strs}
	for i := 0; i < methodSize; i++ {
		off := methodOff + 8*i
		if off < 0 || off+8 > len(b) {
			return nil, errDEX
		}
		classIdx := int(binary.LittleEndian.Uint16(b[off : off+2]))
		nameIdx := int(binary.LittleEndian.Uint32(b[off+4 : off+8]))
		if classIdx >= len(types) || types[classIdx] >= len(strs) || nameIdx >= len(strs) {
			return nil, errDEX
		}
		info.MethodRefs = append(info.MethodRefs, strs[types[classIdx]]+"."+strs[nameIdx])
	}
	return info, nil
}

// readMUTF8 membaca string MUTF-8 Dex yang diawali panjang dalam unit ULEB128.
func readMUTF8(b []byte, off int) (string, error) {
	if off < 0 || off >= len(b) {
		return "", errDEX
	}
	n, p, err := readULEB128(b, off)
	if err != nil {
		return "", err
	}
	if n > dexMaxStringLen || p+n+1 > len(b) {
		return "", errDEX
	}
	// Data MUTF-8 berakhir dengan byte nol. Byte nol tersisa dibiarkan apa adanya.
	return string(b[p : p+n]), nil
}

func readULEB128(b []byte, off int) (int, int, error) {
	result, shift := 0, 0
	for i := 0; i < 5; i++ {
		if off >= len(b) {
			return 0, 0, errDEX
		}
		c := b[off]
		off++
		result |= int(c&0x7f) << shift
		if c&0x80 == 0 {
			return result, off, nil
		}
		shift += 7
	}
	return 0, 0, errDEX
}
