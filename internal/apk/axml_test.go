package apk

import (
	"encoding/binary"
	"testing"
)

// buildAXML membuat AXML minimal berisi satu <uses-permission android:name="...">.
// String pool memakai UTF-16LE agar sesuai format APK asli.
func buildAXML(perm string) []byte {
	strs := []string{"uses-permission", "name", perm}
	var pool []byte
	var offs []uint32
	var data []byte
	for _, s := range strs {
		offs = append(offs, uint32(len(data)))
		u := []rune(s)
		data = binary.LittleEndian.AppendUint16(data, uint16(len(u)))
		for _, r := range u {
			data = binary.LittleEndian.AppendUint16(data, uint16(r))
		}
		data = binary.LittleEndian.AppendUint16(data, 0)
	}
	for _, o := range offs {
		pool = binary.LittleEndian.AppendUint32(pool, o)
	}
	pool = append(pool, data...)
	for len(pool)%4 != 0 {
		pool = append(pool, 0)
	}

	spHeader := make([]byte, 28)
	binary.LittleEndian.PutUint16(spHeader[0:], axmlTypeStringPool)
	binary.LittleEndian.PutUint16(spHeader[2:], 28)
	binary.LittleEndian.PutUint32(spHeader[4:], uint32(28+len(pool)))
	binary.LittleEndian.PutUint32(spHeader[8:], uint32(len(strs)))
	binary.LittleEndian.PutUint32(spHeader[20:], uint32(28+4*len(strs)))
	sp := append(spHeader, pool...)

	start := make([]byte, 36)
	binary.LittleEndian.PutUint16(start[0:], axmlTypeXMLStart)
	binary.LittleEndian.PutUint16(start[2:], 16)
	binary.LittleEndian.PutUint32(start[4:], 36+20)
	binary.LittleEndian.PutUint32(start[20:], 0)
	binary.LittleEndian.PutUint16(start[24:], 20)
	binary.LittleEndian.PutUint16(start[26:], 20)
	binary.LittleEndian.PutUint16(start[28:], 1)
	attr := make([]byte, 20)
	binary.LittleEndian.PutUint32(attr[4:], 1)
	binary.LittleEndian.PutUint32(attr[8:], 2)
	start = append(start, attr...)

	file := make([]byte, 8)
	binary.LittleEndian.PutUint16(file[0:], axmlTypeXMLFile)
	binary.LittleEndian.PutUint16(file[2:], 8)
	body := append(sp, start...)
	binary.LittleEndian.PutUint32(file[4:], uint32(8+len(body)))
	return append(file, body...)
}

func TestParseManifestPermissions(t *testing.T) {
	got, err := ParseManifestPermissions(buildAXML("android.permission.READ_SMS"))
	if err != nil {
		t.Fatalf("parse gagal: %v", err)
	}
	if len(got) != 1 || got[0] != "android.permission.READ_SMS" {
		t.Fatalf("izin = %v", got)
	}
}

func TestParseManifestRejectsGarbage(t *testing.T) {
	if _, err := ParseManifestPermissions([]byte("bukan axml sama sekali")); err == nil {
		t.Fatal("input acak seharusnya ditolak")
	}
}
