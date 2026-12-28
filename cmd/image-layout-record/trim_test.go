package main

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"
)

type entry struct {
	tag, typ uint32
	val      []byte
}

func header(entries ...entry) []byte {
	var index, data []byte
	for _, e := range entries {
		var rec [16]byte
		binary.BigEndian.PutUint32(rec[0:], e.tag)
		binary.BigEndian.PutUint32(rec[4:], e.typ)
		binary.BigEndian.PutUint32(rec[8:], uint32(len(data)))
		binary.BigEndian.PutUint32(rec[12:], 1)
		index = append(index, rec[:]...)
		data = append(data, e.val...)
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(len(entries)))
	out = binary.BigEndian.AppendUint32(out, uint32(len(data)))
	return append(append(out, index...), data...)
}

func str(tag uint32, s string) entry { return entry{tag, rpmTypeString, append([]byte(s), 0)} }

func TestTrimRPMHeader_KeepsOnlyIdentityTags(t *testing.T) {
	epoch := entry{1003, rpmTypeInt32, binary.BigEndian.AppendUint32(nil, 1)}
	in := header(str(1000, "openssl-libs"), str(1004, "a long summary"), str(1001, "3.0.7"), epoch,
		str(1002, "27.el9"), str(1005, "a description"), str(1044, "openssl-3.0.7-27.el9.src.rpm"))
	out, err := trimRPMHeader(in)
	require.NoError(t, err)
	require.Equal(t, uint32(5), binary.BigEndian.Uint32(out[0:4]), "five identity tags kept")
	body := string(out)
	for _, kept := range []string{"openssl-libs\x00", "3.0.7\x00", "27.el9\x00", "openssl-3.0.7-27.el9.src.rpm\x00"} {
		require.Contains(t, body, kept)
	}
	require.NotContains(t, body, "summary")
	require.NotContains(t, body, "description")
	// EPOCH is the third entry; an INT32 value sits on a 4-byte boundary.
	epochEntry := out[8+2*16 : 8+3*16]
	require.Equal(t, uint32(1003), binary.BigEndian.Uint32(epochEntry[0:4]))
	off := binary.BigEndian.Uint32(epochEntry[8:12])
	require.Zero(t, off%4)
	data := out[8+5*16:]
	require.Equal(t, uint32(1), binary.BigEndian.Uint32(data[off:off+4]))

	again, err := trimRPMHeader(out)
	require.NoError(t, err)
	require.Equal(t, out, again, "trimming is idempotent")
}

func TestTrimDpkg_KeepsTheFieldsTheParserReads(t *testing.T) {
	in := "Package: libbrotli1\nStatus: install ok installed\nMaintainer: someone\nSource: brotli\nVersion: 1.0.9-2+b6\nDescription: library\n more text\n\nPackage: zlib1g\nVersion: 1:1.2.13.dfsg-1\n"
	require.Equal(t, "Package: libbrotli1\nStatus: install ok installed\nSource: brotli\nVersion: 1.0.9-2+b6\n\nPackage: zlib1g\nVersion: 1:1.2.13.dfsg-1\n",
		string(trimDpkg([]byte(in))))
}
