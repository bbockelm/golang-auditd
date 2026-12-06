package collect

import "sync"

// registry records which source owns each stream. A stream belongs to exactly one source: the
// first whose AUDIT_READ header names it, or, after a restart, the one whose cursor does. Another
// source may take it over only while its owner is not being followed.
type registry struct {
	mu     sync.Mutex
	owners map[string]string // stream -> source
	active map[string]bool   // sources being followed
}

func newRegistry() *registry {
	return &registry{owners: map[string]string{}, active: map[string]bool{}}
}

// seed records a stream's owner from its cursor, unless the stream already has one.
func (g *registry) seed(source, stream string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.owners[stream]; !ok && stream != "" {
		g.owners[stream] = source
	}
}

// setActive records whether a source is being followed.
func (g *registry) setActive(source string, on bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if on {
		g.active[source] = true
	} else {
		delete(g.active, source)
	}
}

// claim gives stream to source unless another followed source owns it, in which case it returns
// that owner. A source owns one stream at a time.
func (g *registry) claim(source, stream string) (owner string, ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if o, held := g.owners[stream]; held && o != source && g.active[o] {
		return o, false
	}
	for s, o := range g.owners {
		if o == source && s != stream {
			delete(g.owners, s)
		}
	}
	g.owners[stream] = source
	return source, true
}
