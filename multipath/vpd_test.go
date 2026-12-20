package multipath

import (
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func page(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVPDID(t *testing.T) {
	for _, c := range []struct{ name, page, want string }{
		{"NAA 16", "0083 0014 0103 0010 6001405f00000000000000000000abcd", "naa.6001405f00000000000000000000abcd"},
		{"NAA 8", "0083 000c 0103 0008 5000c500a1b2c3d4", "naa.5000c500a1b2c3d4"},
		{"EUI-64", "0083 000c 0102 0008 0025385a91b0beef", "eui.0025385a91b0beef"},
		{"T10 vendor ID", "0083 000c 0201 0008 4c494f2d4f524720", "t10.LIO-ORG"},
		{"NAA over T10", "0083 0018 0201 0008 4c494f2d4f524720 0103 0008 5000c500a1b2c3d4", "naa.5000c500a1b2c3d4"},
		{"the port's NAA is not the unit's", "0083 000c 0113 0008 2000000000000999", ""},
		{"SCSI name string", "0083 0010 0308 000c 69716e2e323030332d303100", "iqn.2003-01"},
		{"truncated designator", "0083 0014 0103 0010 6001405f", ""},
		{"another page", "0080 0004 41424344", ""},
		{"too short", "0083", ""},
	} {
		if got := vpdID(page(t, c.page)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestVPDSerial(t *testing.T) {
	if got := vpdSerial(page(t, "0080 000a 41504d3030303031 2020")); got != "APM00001" {
		t.Errorf("serial %q", got)
	}
	if got := vpdSerial(page(t, "0083 0004 41424344")); got != "" {
		t.Errorf("page 0x83 as a serial: %q", got)
	}
}

func TestWWN(t *testing.T) {
	for in, want := range map[string]string{
		"0x21000024ff3a4b5c":      "21:00:00:24:ff:3a:4b:5c",
		"0x1000":                  "00:00:00:00:00:00:10:00",
		"21:00:00:24:FF:3A:4B:5C": "21:00:00:24:ff:3a:4b:5c",
		"0x0":                     "",
		"0xffffffffffffffff":      "",
		"":                        "",
		"nonsense":                "",
	} {
		if got := wwn(in); got != want {
			t.Errorf("wwn(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNumber(t *testing.T) {
	for in, want := range map[string]int64{"0x1a": 26, "42": 42, "": -1, "0xffffffffffffffff": -1, "0xffffffff": -1, "x": -1} {
		if got := number(in); got != want {
			t.Errorf("number(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestNatural(t *testing.T) {
	s := []string{"host10", "host2", "3:0:10:0", "3:0:2:1", "3:0:2:0", "host1"}
	slices.SortFunc(s, natural)
	if want := []string{"3:0:2:0", "3:0:2:1", "3:0:10:0", "host1", "host2", "host10"}; !slices.Equal(s, want) {
		t.Errorf("%v, want %v", s, want)
	}
}

func TestScsiType(t *testing.T) {
	if scsiType(1) != Tape || scsiType(8) != Changer || scsiType(0x13) != "type 0x13" || scsiType(-1) != Unknown {
		t.Error(scsiType(1), scsiType(8), scsiType(0x13), scsiType(-1))
	}
}
