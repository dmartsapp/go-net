package dns

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Type is a DNS record type. The constants are
// golang.org/x/net/dns/dnsmessage's (dnsmessage.TypeA, dnsmessage.TypeMX and
// the rest), plus [TypeCAA]. Any number is a valid Type; [Client.Query] asks
// for it as it is.
type Type = dnsmessage.Type

// TypeCAA (257) has no constant in dnsmessage; its records are decoded here
// (RFC 8659), as in [RecordOf].
const TypeCAA Type = 257

// Types are the record types ParseType knows by name, in the order to list
// them (for a usage message, say). The slice is shared: do not change it.
var Types = []string{"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "PTR", "CAA"}

var typeByName = map[string]Type{
	"A": dnsmessage.TypeA, "AAAA": dnsmessage.TypeAAAA, "CNAME": dnsmessage.TypeCNAME, "MX": dnsmessage.TypeMX,
	"NS": dnsmessage.TypeNS, "TXT": dnsmessage.TypeTXT, "SOA": dnsmessage.TypeSOA, "SRV": dnsmessage.TypeSRV,
	"PTR": dnsmessage.TypePTR, "CAA": TypeCAA,
}

// ParseType reads a record type by name, in any case: A, aaaa, MX. It knows
// the names in [Types]; another name (or a number such as TYPE65) is an error
// that lists them. For another type, use its dnsmessage constant or a number
// directly.
func ParseType(s string) (Type, error) {
	if t, ok := typeByName[strings.ToUpper(s)]; ok {
		return t, nil
	}
	return 0, fmt.Errorf("unsupported record type %q (supported: %s)", s, strings.Join(Types, ", "))
}

// TypeName is t in dig's spelling: one of [Types] ("A", "MX", ...), and
// "TYPE" with the number for any other type ("TYPE65", "TYPE41" for OPT), as
// RFC 3597 writes unknown types.
func TypeName(t Type) string {
	for name, known := range typeByName {
		if known == t {
			return name
		}
	}
	return "TYPE" + strconv.Itoa(int(t))
}

var rcodeNames = map[dnsmessage.RCode]string{
	dnsmessage.RCodeSuccess: "NOERROR", dnsmessage.RCodeFormatError: "FORMERR", dnsmessage.RCodeServerFailure: "SERVFAIL",
	dnsmessage.RCodeNameError: "NXDOMAIN", dnsmessage.RCodeNotImplemented: "NOTIMP", dnsmessage.RCodeRefused: "REFUSED",
}

// RCodeName is a response code in dig's spelling: NOERROR (0), FORMERR (1),
// SERVFAIL (2), NXDOMAIN (3), NOTIMP (4), REFUSED (5), and "RCODE" with the
// number for any other ("RCODE9").
func RCodeName(c dnsmessage.RCode) string {
	if n, ok := rcodeNames[c]; ok {
		return n
	}
	return "RCODE" + strconv.Itoa(int(c))
}

// Flags are the header flags that are set, as dig shows them and in dig's
// order: qr (a response), aa (authoritative), tc (truncated), rd (recursion
// desired), ra (recursion available), ad (authentic data, DNSSEC-validated)
// and cd (checking disabled). None set gives an empty, non-nil slice.
func Flags(h dnsmessage.Header) []string {
	flags := []string{}
	for _, f := range []struct {
		on   bool
		name string
	}{{h.Response, "qr"}, {h.Authoritative, "aa"}, {h.Truncated, "tc"}, {h.RecursionDesired, "rd"}, {h.RecursionAvailable, "ra"}, {h.AuthenticData, "ad"}, {h.CheckingDisabled, "cd"}} {
		if f.on {
			flags = append(flags, f.name)
		}
	}
	return flags
}

// Record is a resource record as text, the way dig writes it. Data by type:
//
//	A, AAAA          192.0.2.1, 2001:db8::1
//	CNAME, NS, PTR   target.example.com.
//	MX               preference exchange: 10 mail.example.com.
//	SRV              priority weight port target: 10 5 5060 sip.example.com.
//	SOA              mname rname serial refresh retry expire minimum
//	TXT              the strings joined, without quotes (Strings keeps them apart)
//	CAA              flags tag "value": 0 issue "letsencrypt.org"
//	any other type   RFC 3597's generic form: \# 4 c0000201
type Record struct {
	Name    string   // the owner, fully qualified
	Type    string   // TypeName of its type
	TTL     uint32   // seconds
	Data    string   // the record's data: "192.0.2.1", "10 mail.example.com.", ...
	Strings []string // a TXT record's strings, as they came; Data joins them
}

// RecordOf writes one resource record as text; see [Record] for the form of
// each type's Data.
func RecordOf(r dnsmessage.Resource) Record {
	rec := Record{Name: r.Header.Name.String(), Type: TypeName(r.Header.Type), TTL: r.Header.TTL}
	switch b := r.Body.(type) {
	case *dnsmessage.AResource:
		rec.Data = netip.AddrFrom4(b.A).String()
	case *dnsmessage.AAAAResource:
		rec.Data = netip.AddrFrom16(b.AAAA).String()
	case *dnsmessage.CNAMEResource:
		rec.Data = b.CNAME.String()
	case *dnsmessage.NSResource:
		rec.Data = b.NS.String()
	case *dnsmessage.PTRResource:
		rec.Data = b.PTR.String()
	case *dnsmessage.MXResource:
		rec.Data = fmt.Sprintf("%d %s", b.Pref, b.MX)
	case *dnsmessage.SRVResource:
		rec.Data = fmt.Sprintf("%d %d %d %s", b.Priority, b.Weight, b.Port, b.Target)
	case *dnsmessage.SOAResource:
		rec.Data = fmt.Sprintf("%s %s %d %d %d %d %d", b.NS, b.MBox, b.Serial, b.Refresh, b.Retry, b.Expire, b.MinTTL)
	case *dnsmessage.TXTResource:
		rec.Strings = append([]string{}, b.TXT...)
		rec.Data = strings.Join(b.TXT, "")
	case *dnsmessage.UnknownResource:
		if r.Header.Type == TypeCAA {
			rec.Data = caaText(b.Data)
		} else {
			rec.Data = fmt.Sprintf("\\# %d %s", len(b.Data), hex.EncodeToString(b.Data))
		}
	default:
		rec.Data = "?"
	}
	return rec
}

// caaText writes a CAA record as flags, tag and value: 0 issue "letsencrypt.org".
func caaText(data []byte) string {
	if len(data) < 2 || 2+int(data[1]) > len(data) {
		return fmt.Sprintf("\\# %d %s", len(data), hex.EncodeToString(data))
	}
	tagLen := int(data[1])
	return fmt.Sprintf("%d %s %s", data[0], string(data[2:2+tagLen]), strconv.Quote(string(data[2+tagLen:])))
}

// Records writes a section of a message (Answers, Authorities or
// Additionals) as text, in order, leaving out the EDNS pseudo-record (OPT). An
// empty section gives an empty, non-nil slice.
func Records(section []dnsmessage.Resource) []Record {
	out := make([]Record, 0, len(section))
	for _, r := range section {
		if r.Header.Type != dnsmessage.TypeOPT {
			out = append(out, RecordOf(r))
		}
	}
	return out
}
