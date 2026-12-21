package apk

import (
	"encoding/binary"
	"testing"
)

// buildDEX membuat DEX minimal dengan string pool, type_ids, dan satu method_id.
// Layout disusun sesuai header DEX: tabel id diletakkan setelah header.
func buildDEX(className, methodName string) []byte {
	strs := []string{className, methodName, "Ljava/lang/Object;"}
	// Indeks: 0 = nama kelas (tipe), 1 = nama metode, 2 = tipe lain.
	types := []uint32{0, 2}

	const hdr = dexHeaderSize
	strIDsOff := hdr
	typeIDsOff := strIDsOff + 4*len(strs)
	methodIDsOff := typeIDsOff + 4*len(types)
	dataOff := methodIDsOff + 8

	var data []byte
	var dataOffs []uint32
	for _, s := range strs {
		dataOffs = append(dataOffs, uint32(dataOff+len(data)))
		data = append(data, byte(len(s)))
		data = append(data, []byte(s)...)
		data = append(data, 0)
	}

	buf := make([]byte, dataOff)
	copy(buf[0:], dexMagic)
	copy(buf[4:], "035\x00")
	binary.LittleEndian.PutUint32(buf[0x38:], uint32(len(strs)))
	binary.LittleEndian.PutUint32(buf[0x3C:], uint32(strIDsOff))
	binary.LittleEndian.PutUint32(buf[0x40:], uint32(len(types)))
	binary.LittleEndian.PutUint32(buf[0x44:], uint32(typeIDsOff))
	binary.LittleEndian.PutUint32(buf[0x58:], 1)
	binary.LittleEndian.PutUint32(buf[0x5C:], uint32(methodIDsOff))

	for i, o := range dataOffs {
		binary.LittleEndian.PutUint32(buf[strIDsOff+4*i:], o)
	}
	for i, t := range types {
		binary.LittleEndian.PutUint32(buf[typeIDsOff+4*i:], t)
	}
	// method_id 0: class = type index 0 (Lx/y;), name = string index 1.
	binary.LittleEndian.PutUint16(buf[methodIDsOff:], 0)
	binary.LittleEndian.PutUint16(buf[methodIDsOff+2:], 0)
	binary.LittleEndian.PutUint32(buf[methodIDsOff+4:], 1)

	return append(buf, data...)
}

func TestParseDEXMethodRef(t *testing.T) {
	info, err := ParseDEX(buildDEX("Lx/y;", "sendTextMessage"))
	if err != nil {
		t.Fatalf("parse gagal: %v", err)
	}
	want := "Lx/y;.sendTextMessage"
	found := false
	for _, m := range info.MethodRefs {
		if m == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("method refs = %v, tidak memuat %q", info.MethodRefs, want)
	}
}

func TestParseDEXRejectsGarbage(t *testing.T) {
	if _, err := ParseDEX([]byte("bukan dex sama sekali, panjangnya cukup untuk header palsu")); err == nil {
		t.Fatal("input acak seharusnya ditolak")
	}
}
