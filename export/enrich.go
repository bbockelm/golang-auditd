package export

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ASNInfo is what an ip2asn dataset says of an address.
type ASNInfo struct {
	ASN     uint32
	Country string
	Name    string
}

type asnRange struct {
	start, end netip.Addr
	info       ASNInfo
}

// ASNTable is one or more ip2asn datasets (https://iptoasn.com): tab-separated lines of
// range_start, range_end, AS_number, country_code, AS_description, both ends inclusive. IPv4 and
// IPv6 ranges may come from separate files or one combined file. A ".gz" file is read through
// gzip.
type ASNTable struct {
	v4, v6 []asnRange
}

// Dataset describes an enrichment file an export used.
type Dataset struct {
	File     string    `json:"file"` // the file's base name
	Format   string    `json:"format"`
	SHA256   string    `json:"sha256"` // of the file as read, compressed or not
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	Ranges   int       `json:"ranges"`
}

// FormatIP2ASN is the ip2asn TSV format.
const FormatIP2ASN = "ip2asn-tsv"

// LoadASN reads ip2asn files. It reads nothing from the network.
func LoadASN(paths []string) (*ASNTable, []Dataset, error) {
	t := &ASNTable{}
	var sets []Dataset
	for _, p := range paths {
		d, err := t.loadFile(p)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", p, err)
		}
		sets = append(sets, d)
	}
	for _, rs := range [][]asnRange{t.v4, t.v6} {
		sort.Slice(rs, func(i, j int) bool { return rs[i].start.Less(rs[j].start) })
	}
	return t, sets, nil
}

func (t *ASNTable) loadFile(path string) (Dataset, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the dataset
	if err != nil {
		return Dataset{}, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return Dataset{}, err
	}
	h := sha256.New()
	r := io.TeeReader(f, h)
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return Dataset{}, err
		}
		defer func() { _ = gz.Close() }()
		r = gz
	}
	n, err := t.read(r)
	if err != nil {
		return Dataset{}, err
	}
	// Hash whatever gzip left unread, so the digest is the file's.
	if _, err := io.Copy(h, f); err != nil {
		return Dataset{}, err
	}
	return Dataset{File: filepath.Base(path), Format: FormatIP2ASN, SHA256: hex.EncodeToString(h.Sum(nil)),
		Size: st.Size(), Modified: st.ModTime().UTC(), Ranges: n}, nil
}

// read adds the ranges of one dataset and returns how many it read.
func (t *ASNTable) read(r io.Reader) (int, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n, line := 0, 0
	for sc.Scan() {
		line++
		text := strings.TrimRight(sc.Text(), "\r")
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		f := strings.Split(text, "\t")
		if len(f) < 5 {
			return n, fmt.Errorf("line %d: want 5 tab-separated fields, have %d", line, len(f))
		}
		start, err1 := netip.ParseAddr(f[0])
		end, err2 := netip.ParseAddr(f[1])
		asn, err3 := strconv.ParseUint(f[2], 10, 32)
		if err1 != nil || err2 != nil || err3 != nil {
			return n, fmt.Errorf("line %d: unreadable range or AS number", line)
		}
		start, end = start.Unmap(), end.Unmap()
		if start.Is4() != end.Is4() || end.Less(start) {
			return n, fmt.Errorf("line %d: %s-%s is not a range", line, f[0], f[1])
		}
		rg := asnRange{start: start, end: end, info: ASNInfo{ASN: uint32(asn), Country: f[3], Name: strings.Join(f[4:], "\t")}}
		if start.Is4() {
			t.v4 = append(t.v4, rg)
		} else {
			t.v6 = append(t.v6, rg)
		}
		n++
	}
	return n, sc.Err()
}

// Lookup returns what the datasets say of an address. ok is false when no range holds it, or the
// range holding it is not routed (AS 0).
func (t *ASNTable) Lookup(a netip.Addr) (ASNInfo, bool) {
	if t == nil {
		return ASNInfo{}, false
	}
	a = a.Unmap().WithZone("")
	rs := t.v6
	if a.Is4() {
		rs = t.v4
	}
	// The last range starting at or below a.
	i := sort.Search(len(rs), func(i int) bool { return a.Less(rs[i].start) }) - 1
	if i < 0 || rs[i].end.Less(a) || rs[i].info.ASN == 0 {
		return ASNInfo{}, false
	}
	return rs[i].info, true
}
