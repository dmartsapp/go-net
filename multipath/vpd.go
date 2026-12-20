package multipath

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// vpdID is the logical unit's identifier from VPD page 0x83, in the form the
// kernel's wwid attribute writes it - for kernels that have no wwid. Only the
// designators of the logical unit itself count (association 0), not those of
// the port it was reached through; NAA is preferred, then EUI-64, then a T10
// vendor ID, then a SCSI name string. "" when there is none.
func vpdID(page []byte) string {
	if len(page) < 4 || page[1] != 0x83 {
		return ""
	}
	end := pageEnd(page)
	best, bestRank := "", 0
	for d := 4; d+4 <= end; {
		size := int(page[d+3])
		body := page[d+4 : min(d+4+size, end)]
		assoc := page[d+1] >> 4 & 0x3
		kind := page[d+1] & 0xf
		d += 4 + size
		if assoc != 0 || len(body) < size {
			continue
		}
		id, rank := "", 0
		switch kind {
		case 0x3: // NAA
			if size == 8 || size == 16 {
				id, rank = "naa."+hex.EncodeToString(body), 4
			}
		case 0x2: // EUI-64
			if size == 8 || size == 12 || size == 16 {
				id, rank = "eui."+hex.EncodeToString(body), 3
			}
		case 0x1: // T10 vendor ID
			id, rank = "t10."+printable(body), 2
		case 0x8: // SCSI name string
			id, rank = printable(body), 1
		}
		if rank > bestRank && id != "" && id != "t10." {
			best, bestRank = id, rank
		}
	}
	return best
}

// vpdSerial is the unit serial number in VPD page 0x80; "" when there is none.
func vpdSerial(page []byte) string {
	if len(page) < 4 || page[1] != 0x80 {
		return ""
	}
	end := pageEnd(page)
	return strings.TrimSpace(printable(page[4:end]))
}

// pageEnd is where a VPD page ends: its 4-byte header plus the length the
// header gives, or the bytes there are if fewer.
func pageEnd(page []byte) int {
	return min(4+(int(page[2])<<8|int(page[3])), len(page))
}

// printable is text from a device with what is not printable ASCII left out,
// and the NULs that pad it removed.
func printable(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			s.WriteByte(c)
		}
	}
	return strings.TrimRight(s.String(), " ")
}

// scsiType names a SCSI peripheral device type.
func scsiType(code int64) Type {
	names := map[int64]Type{
		0x00: Disk, 0x01: Tape, 0x02: Printer, 0x03: Processor, 0x04: WORM,
		0x05: CDROM, 0x06: Scanner, 0x07: Optical, 0x08: Changer, 0x09: Comms,
		0x0c: ArrayController, 0x0d: Enclosure, 0x0e: SimplifiedDisk,
		0x0f: CardReader, 0x10: Bridge, 0x11: ObjectStorage, 0x12: Automation,
		0x14: ZonedDisk, 0x1e: WellKnown, 0x1f: Unknown,
	}
	if t, ok := names[code]; ok {
		return t
	}
	if code < 0 {
		return Unknown
	}
	return Type(fmt.Sprintf("type 0x%02x", code))
}
