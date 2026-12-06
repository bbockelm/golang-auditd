package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// randomToken returns n random bytes, base64url encoded.
func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read does not fail
	return base64.RawURLEncoding.EncodeToString(b)
}

func keyedHash(key []byte, parts ...string) string {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write([]byte(p))
		m.Write([]byte{0})
	}
	return hex.EncodeToString(m.Sum(nil))
}

var errFull = errors.New("too many entries")

// ttlMap is a bounded map whose entries expire.
type ttlMap[V any] struct {
	mu  sync.Mutex
	m   map[string]ttlEntry[V]
	max int
}

type ttlEntry[V any] struct {
	v       V
	expires time.Time
}

func newTTLMap[V any](maxEntries int) *ttlMap[V] {
	return &ttlMap[V]{m: map[string]ttlEntry[V]{}, max: maxEntries}
}

// put stores v under k for ttl; errFull when the map is full of live entries.
func (t *ttlMap[V]) put(k string, v V, ttl time.Duration) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	if len(t.m) >= t.max {
		for key, e := range t.m {
			if now.After(e.expires) {
				delete(t.m, key)
			}
		}
		if len(t.m) >= t.max {
			return errFull
		}
	}
	t.m[k] = ttlEntry[V]{v: v, expires: now.Add(ttl)}
	return nil
}

func (t *ttlMap[V]) get(k string) (V, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[k]
	if !ok || time.Now().After(e.expires) {
		delete(t.m, k)
		var zero V
		return zero, false
	}
	return e.v, true
}

// take returns and removes the entry under k.
func (t *ttlMap[V]) take(k string) (V, bool) {
	v, ok := t.get(k)
	t.mu.Lock()
	delete(t.m, k)
	t.mu.Unlock()
	return v, ok
}

// update replaces the value under k, keeping its expiry.
func (t *ttlMap[V]) update(k string, f func(*V)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.m[k]; ok {
		f(&e.v)
		t.m[k] = e
	}
}

// ClientAddr is the address a request came from: the peer, or, when the peer is a trusted proxy,
// the right-most X-Forwarded-For entry that is not one.
func (p *Provider) ClientAddr(r *http.Request) string {
	return ClientAddr(r, p.cfg.TrustedProxies)
}

// ClientAddr is the address a request came from, believing X-Forwarded-For only from trusted.
func ClientAddr(r *http.Request, trusted []netip.Prefix) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	isTrusted := func(a netip.Addr) bool {
		for _, p := range trusted {
			if p.Contains(a.Unmap()) {
				return true
			}
		}
		return false
	}
	if !isTrusted(addr) {
		return addr.Unmap().String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if !isTrusted(a) {
			return a.Unmap().String()
		}
	}
	return addr.Unmap().String()
}

// limiter is a per-address token bucket.
type limiter struct {
	mu    sync.Mutex
	r     rate.Limit
	burst int
	m     map[string]*rate.Limiter
}

func newLimiter(perSecond float64, burst int) *limiter {
	return &limiter{r: rate.Limit(perSecond), burst: burst, m: map[string]*rate.Limiter{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.m) > 10000 {
		l.m = map[string]*rate.Limiter{} // start over rather than grow without bound
	}
	lim := l.m[key]
	if lim == nil {
		lim = rate.NewLimiter(l.r, l.burst)
		l.m[key] = lim
	}
	return lim.Allow()
}
