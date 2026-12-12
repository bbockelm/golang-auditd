package export

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/PelicanPlatform/classad/db"

	"github.com/bbockelm/golang-auditd/store"
)

// Attributes of the export tables' rows.
const (
	AttrExportID  = "ExportId"
	AttrRecipient = "Recipient"
	AttrClass     = "Class"
	// AttrValue is the value a pseudonym stands for, when old-ClassAd text can carry it as it is;
	// AttrValueBase64 always holds it, base64-encoded.
	AttrValue        = "Value"
	AttrValueBase64  = "ValueBase64"
	AttrPseudonym    = "Pseudonym"
	AttrExportTime   = "ExportTime" // Unix seconds
	AttrWindowStart  = "WindowStart"
	AttrWindowEnd    = "WindowEnd"
	AttrPolicySHA256 = "PolicySHA256"
	AttrPolicy       = "PolicyBase64"   // the policy file, base64-encoded
	AttrDatasets     = "DatasetsBase64" // the datasets, JSON, base64-encoded
	AttrRecords      = "Records"
	AttrExcluded     = "Excluded"
	AttrPseudonyms   = "Pseudonyms"
	AttrManifest     = "ManifestBase64" // manifest.json, base64-encoded
	AttrRunBy        = "RunBy"
	AttrRunByOSUser  = "RunByOSUser"
	AttrLookupTime   = "LookupTime" // Unix seconds
	AttrFound        = "Found"
	AttrLookupReason = "Reason"
)

// archiveConfig is the export archives' configuration: no retention, so a mapping lasts as long
// as anyone may need to re-identify what was exported with it.
func archiveConfig(table string) db.ArchiveConfig {
	switch table {
	case store.TableExportPseudonyms:
		return db.ArchiveConfig{CategoricalAttrs: []string{AttrExportID, AttrRecipient, AttrClass}, ZoneAttrs: []string{AttrExportTime}}
	case store.TableExportReidentifications:
		return db.ArchiveConfig{CategoricalAttrs: []string{AttrExportID, AttrRunBy}, ZoneAttrs: []string{AttrLookupTime}}
	}
	return db.ArchiveConfig{CategoricalAttrs: []string{AttrExportID, AttrRecipient, AttrRunBy}, ZoneAttrs: []string{AttrExportTime}}
}

// ensureArchives creates the export archives that do not exist.
func ensureArchives(ctx context.Context, d DB, names ...string) error {
	have, err := d.ArchiveTables(ctx)
	if err != nil {
		return fmt.Errorf("listing archives: %w", err)
	}
	for _, n := range names {
		if slices.Contains(have, n) {
			continue
		}
		if err := d.CreateArchiveTable(ctx, n, archiveConfig(n)); err != nil {
			return fmt.Errorf("creating archive %s: %w", n, err)
		}
	}
	return nil
}

// appendConcurrency bounds the mapping rows appended at once.
const appendConcurrency = 8

// storeExport appends an export's pseudonym mapping, then its audit_exports row: an export
// whose row is missing did not complete.
func storeExport(ctx context.Context, d DB, res *Result, req Request, created time.Time) error {
	if err := ensureArchives(ctx, d, store.TableExportPseudonyms, store.TableExports); err != nil {
		return err
	}
	rows := make(chan Mapping)
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for range appendConcurrency {
		wg.Go(func() {
			for m := range rows {
				ad := classad.New()
				ad.InsertAttrString(AttrExportID, res.ID)
				ad.InsertAttrString(AttrRecipient, req.Recipient)
				ad.InsertAttrString(AttrClass, m.Class)
				if textSafe(m.Value) {
					ad.InsertAttrString(AttrValue, m.Value)
				}
				ad.InsertAttrString(AttrValueBase64, b64(m.Value))
				ad.InsertAttrString(AttrPseudonym, m.Pseudonym)
				ad.InsertAttr(AttrExportTime, created.Unix())
				if err := d.ArchiveAppend(ctx, store.TableExportPseudonyms, ad.MarshalOld()); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
				}
			}
		})
	}
	for _, m := range res.Mappings {
		rows <- m
	}
	close(rows)
	wg.Wait()
	if firstErr != nil {
		return firstErr
	}
	man, err := json.Marshal(res.Manifest)
	if err != nil {
		return err
	}
	sets, err := json.Marshal(res.Manifest.Datasets)
	if err != nil {
		return err
	}
	ad := classad.New()
	ad.InsertAttrString(AttrExportID, res.ID)
	ad.InsertAttrString(AttrRecipient, req.Recipient)
	ad.InsertAttr(AttrExportTime, created.Unix())
	ad.InsertAttr(AttrWindowStart, res.Manifest.Window.Since.Unix())
	ad.InsertAttr(AttrWindowEnd, res.Manifest.Window.Until.Unix())
	ad.InsertAttrString(AttrPolicySHA256, req.Policy.SHA256)
	ad.InsertAttrString(AttrPolicy, b64(string(req.Policy.Raw)))
	ad.InsertAttrString(AttrDatasets, b64(string(sets)))
	ad.InsertAttr(AttrRecords, int64(res.Manifest.Counts.Exported))
	ad.InsertAttr(AttrExcluded, int64(res.Manifest.Counts.Excluded))
	ad.InsertAttr(AttrPseudonyms, int64(len(res.Mappings)))
	ad.InsertAttrString(AttrManifest, b64(string(man)))
	ad.InsertAttrString(AttrRunBy, textOnly(req.Who.Identity))
	ad.InsertAttrString(AttrRunByOSUser, textOnly(req.Who.OSUser))
	return d.ArchiveAppend(ctx, store.TableExports, ad.MarshalOld())
}

// textSafe reports whether old-ClassAd text, which the HTCondorDB's text appends and reads use,
// carries s as it is: no backslash, and no control character.
func textSafe(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == '\\' || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// textOnly is s with what old-ClassAd text cannot carry replaced by spaces.
func textOnly(s string) string {
	if textSafe(s) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if r == '\\' || r == utf8.RuneError || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// Reidentification is the answer to one lookup.
type Reidentification struct {
	ExportID  string `json:"exportId"`
	Pseudonym string `json:"pseudonym"`
	Found     bool   `json:"found"`
	Class     string `json:"class,omitempty"`
	Value     string `json:"value,omitempty"`
	Recipient string `json:"recipient,omitempty"`
}

// ErrConflict is a pseudonym the mapping table maps to more than one value.
var ErrConflict = errors.New("the mapping table holds more than one value for this pseudonym")

// Reidentify maps pseudonyms of one export back to their values. Each lookup is recorded in
// store.TableExportReidentifications before any value is returned: when the record cannot be
// stored, nothing is returned.
func Reidentify(ctx context.Context, d DB, exportID string, pseudonyms []string, who Who, reason string, now time.Time) ([]Reidentification, error) {
	if strings.TrimSpace(exportID) == "" {
		return nil, errors.New("reidentify: name the export")
	}
	have, err := d.ArchiveTables(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Reidentification, 0, len(pseudonyms))
	for _, p := range pseudonyms {
		r := Reidentification{ExportID: exportID, Pseudonym: p}
		if slices.Contains(have, store.TableExportPseudonyms) {
			texts, err := d.ArchiveQuery(ctx, store.TableExportPseudonyms, fmt.Sprintf("%s == %s && %s == %s",
				AttrExportID, store.StringLit(exportID), AttrPseudonym, store.StringLit(p)), 0)
			if err != nil {
				return nil, err
			}
			for _, text := range texts {
				ad, err := store.ParseAd(text)
				if err != nil {
					return nil, err
				}
				class, _ := ad.EvaluateAttrString(AttrClass)
				enc, _ := ad.EvaluateAttrString(AttrValueBase64)
				v, err := base64.StdEncoding.DecodeString(enc)
				if err != nil {
					return nil, fmt.Errorf("reidentify %s in %s: unreadable %s: %w", p, exportID, AttrValueBase64, err)
				}
				value := string(v)
				recip, _ := ad.EvaluateAttrString(AttrRecipient)
				if r.Found && (class != r.Class || value != r.Value) {
					return nil, fmt.Errorf("reidentify %s in %s: %w", p, exportID, ErrConflict)
				}
				r.Found, r.Class, r.Value, r.Recipient = true, class, value, recip
			}
		}
		out = append(out, r)
	}
	if err := ensureArchives(ctx, d, store.TableExportReidentifications); err != nil {
		return nil, fmt.Errorf("reidentify: %w (nothing looked up was shown)", err)
	}
	for _, r := range out {
		ad := classad.New()
		ad.InsertAttr(AttrLookupTime, now.Unix())
		ad.InsertAttrString(AttrExportID, exportID)
		ad.InsertAttrString(AttrPseudonym, r.Pseudonym)
		ad.InsertAttrBool(AttrFound, r.Found)
		ad.InsertAttrString(AttrClass, r.Class)
		ad.InsertAttrString(AttrRunBy, textOnly(who.Identity))
		ad.InsertAttrString(AttrRunByOSUser, textOnly(who.OSUser))
		ad.InsertAttrString(AttrLookupReason, textOnly(reason))
		if err := d.ArchiveAppend(ctx, store.TableExportReidentifications, ad.MarshalOld()); err != nil {
			return nil, fmt.Errorf("reidentify: recording the lookup: %w (nothing looked up was shown)", err)
		}
	}
	return out, nil
}

// Row is one audit_exports row, as the exports command lists it.
type Row struct {
	ID           string    `json:"exportId"`
	Recipient    string    `json:"recipient"`
	Time         time.Time `json:"time"`
	Since        time.Time `json:"since"`
	Until        time.Time `json:"until"`
	Records      int64     `json:"records"`
	Excluded     int64     `json:"excluded"`
	Pseudonyms   int64     `json:"pseudonyms"`
	PolicySHA256 string    `json:"policySha256"`
	RunBy        string    `json:"runBy"`
	RunByOSUser  string    `json:"runByOsUser"`
}

// ListExports reads audit_exports, newest first.
func ListExports(ctx context.Context, d DB) ([]Row, error) {
	have, err := d.ArchiveTables(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(have, store.TableExports) {
		return []Row{}, nil
	}
	texts, err := d.ArchiveQuery(ctx, store.TableExports, "true", 0)
	if err != nil {
		return nil, err
	}
	out := make([]Row, 0, len(texts))
	for _, text := range texts {
		ad, err := store.ParseAd(text)
		if err != nil {
			return nil, err
		}
		str := func(a string) string { v, _ := ad.EvaluateAttrString(a); return v }
		num := func(a string) int64 { v, _ := ad.EvaluateAttrInt(a); return v }
		out = append(out, Row{ID: str(AttrExportID), Recipient: str(AttrRecipient), Time: time.Unix(num(AttrExportTime), 0).UTC(),
			Since: time.Unix(num(AttrWindowStart), 0).UTC(), Until: time.Unix(num(AttrWindowEnd), 0).UTC(),
			Records: num(AttrRecords), Excluded: num(AttrExcluded), Pseudonyms: num(AttrPseudonyms),
			PolicySHA256: str(AttrPolicySHA256), RunBy: str(AttrRunBy), RunByOSUser: str(AttrRunByOSUser)})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Time.Equal(out[j].Time) {
			return out[i].Time.After(out[j].Time)
		}
		return out[i].ID > out[j].ID
	})
	return out, nil
}
