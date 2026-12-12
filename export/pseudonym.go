package export

import (
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Mapping is one pseudonym an export issued, and the value it stands for.
type Mapping struct {
	Class     string
	Value     string
	Pseudonym string
}

// Pseudonyms issues the pseudonyms of one export: "<class>:<random>", drawn from a CSPRNG, the
// same for one (class, value) throughout the export, and unrelated to the value, so two exports
// cannot be joined on them.
type Pseudonyms struct {
	rand  io.Reader
	byKey map[[2]string]string
	used  map[string]bool
}

// pseudonymBytes is how much randomness a pseudonym carries.
const pseudonymBytes = 10

var pseudonymEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// NewPseudonyms returns an empty set drawing from r (crypto/rand when nil).
func NewPseudonyms(r io.Reader) *Pseudonyms {
	if r == nil {
		r = rand.Reader
	}
	return &Pseudonyms{rand: r, byKey: map[[2]string]string{}, used: map[string]bool{}}
}

// Get returns the pseudonym of value in class, issuing one the first time.
func (p *Pseudonyms) Get(class, value string) (string, error) {
	k := [2]string{class, value}
	if s, ok := p.byKey[k]; ok {
		return s, nil
	}
	b := make([]byte, pseudonymBytes)
	for range 8 {
		if _, err := io.ReadFull(p.rand, b); err != nil {
			return "", fmt.Errorf("drawing a pseudonym: %w", err)
		}
		s := class + ":" + pseudonymEncoding.EncodeToString(b)
		if !p.used[s] {
			p.used[s] = true
			p.byKey[k] = s
			return s, nil
		}
	}
	return "", fmt.Errorf("drawing a pseudonym: the random source repeats itself")
}

// Mappings are every pseudonym issued, by class and pseudonym.
func (p *Pseudonyms) Mappings() []Mapping {
	out := make([]Mapping, 0, len(p.byKey))
	for k, s := range p.byKey {
		out = append(out, Mapping{Class: k[0], Value: k[1], Pseudonym: s})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Class != out[j].Class {
			return out[i].Class < out[j].Class
		}
		return out[i].Pseudonym < out[j].Pseudonym
	})
	return out
}

// ByClass counts the pseudonyms issued in each class.
func (p *Pseudonyms) ByClass() map[string]int {
	out := map[string]int{}
	for k := range p.byKey {
		out[k[0]]++
	}
	return out
}

// IsPseudonym reports whether s has a pseudonym's shape.
func IsPseudonym(s string) bool {
	class, rest, ok := strings.Cut(s, ":")
	if !ok || !classRE.MatchString(class) {
		return false
	}
	b, err := pseudonymEncoding.DecodeString(rest)
	return err == nil && len(b) == pseudonymBytes
}
