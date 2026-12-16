package netlink

import (
	"bytes"
	"testing"
)

func TestAttrsRoundTrip(t *testing.T) {
	var b []byte
	b = AppendAttr(b, 1, []byte("abc")) // padded to 8
	b = AppendAttr(b, 2, U32(7))        // 8
	b = AppendNested(b, 3, AppendAttr(nil, 4, U16(9)))
	if len(b)%4 != 0 {
		t.Fatalf("not padded: %d bytes", len(b))
	}
	got := ParseAttrs(b)
	if len(got) != 3 || got[0].Type != 1 || string(got[0].Data) != "abc" || Native.Uint32(got[1].Data) != 7 || got[2].Type != 3 {
		t.Fatalf("%+v", got)
	}
	inner := ParseAttrs(got[2].Data)
	if len(inner) != 1 || inner[0].Type != 4 || Native.Uint16(inner[0].Data) != 9 {
		t.Fatalf("nested %+v", inner)
	}
}

func TestParseAttrsStopsAtTruncation(t *testing.T) {
	b := AppendAttr(nil, 1, []byte("abcd"))
	b = AppendAttr(b, 2, []byte("efgh"))
	// The second attribute claims more than there is.
	bad := append([]byte(nil), b...)
	Native.PutUint16(bad[8:10], 200)
	if got := ParseAttrs(bad); len(got) != 1 {
		t.Errorf("read %d attributes from a truncated message", len(got))
	}
	if got := ParseAttrs([]byte{1, 0}); len(got) != 0 {
		t.Errorf("read %d attributes from 2 bytes", len(got))
	}
	// A length under the header's own size.
	if got := ParseAttrs([]byte{2, 0, 1, 0, 0, 0, 0, 0}); len(got) != 0 {
		t.Errorf("read an attribute shorter than its header")
	}
}

func TestStrings(t *testing.T) {
	if !bytes.Equal(CString("lo"), []byte{'l', 'o', 0}) || String([]byte{'l', 'o', 0, 'x'}) != "lo" || String([]byte("eth0")) != "eth0" {
		t.Error("string attributes")
	}
}

func FuzzParseAttrs(f *testing.F) {
	f.Add(AppendNested(AppendAttr(nil, 1, []byte("x")), 2, AppendAttr(nil, 3, nil)))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, a := range ParseAttrs(b) {
			_ = ParseAttrs(a.Data)
		}
	})
}

func TestNumbers(t *testing.T) {
	if Uint16(U16(0xbeef)) != 0xbeef || Uint32(U32(0xdeadbeef)) != 0xdeadbeef {
		t.Error("U16/U32 do not round-trip")
	}
	b := make([]byte, 8)
	Native.PutUint64(b, 1<<40+7)
	if Uint64(b) != 1<<40+7 {
		t.Error("Uint64")
	}
	if Uint16([]byte{1}) != 0 || Uint32([]byte{1, 2, 3}) != 0 || Uint64(make([]byte, 7)) != 0 {
		t.Error("short values decode as 0")
	}
}

func TestAppendAttrRefusesWhatItsLengthCannotSay(t *testing.T) {
	b := AppendAttr(nil, 1, make([]byte, maxAttrData))
	if got := ParseAttrs(b); len(got) != 1 || len(got[0].Data) != maxAttrData {
		t.Fatalf("the longest attribute read back as %d attributes", len(got))
	}
	defer func() {
		if recover() == nil {
			t.Error("a 65532-byte attribute was appended: its length wrapped, and the rest of it would read as attributes")
		}
	}()
	AppendAttr(nil, 1, make([]byte, maxAttrData+1))
}
