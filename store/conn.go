// Package store is auditd's side of its HTCondorDB: the dbrpc connection, the audit and
// audit_sources tables, the de-duplicating archive writer, and the cursor kept in each source's
// audit_sources row.
package store

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/dbrpc"
)

// Dialer opens a dbrpc client to the HTCondorDB. The returned func closes it.
type Dialer func(ctx context.Context) (*dbrpc.Client, func(), error)

// DefaultCallTimeout bounds one call to the HTCondorDB.
const DefaultCallTimeout = 30 * time.Second

// Conn holds one dbrpc client, dialing it on first use and again after it fails. It is safe for
// concurrent use; calls share the client (dbrpc multiplexes requests on one connection).
type Conn struct {
	dial    Dialer
	timeout time.Duration

	mu    sync.Mutex
	c     *dbrpc.Client
	close func()
}

// NewConn returns a Conn that dials with dial. timeout bounds each call (0: DefaultCallTimeout).
func NewConn(dial Dialer, timeout time.Duration) *Conn {
	if timeout <= 0 {
		timeout = DefaultCallTimeout
	}
	return &Conn{dial: dial, timeout: timeout}
}

func (c *Conn) client(ctx context.Context) (*dbrpc.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.c != nil {
		return c.c, nil
	}
	cl, closeFn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	c.c, c.close = cl, closeFn
	return cl, nil
}

// drop closes cl if it is still the current client, so the next call dials again.
func (c *Conn) drop(cl *dbrpc.Client) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.c != cl {
		return
	}
	if c.close != nil {
		c.close()
	}
	c.c, c.close = nil, nil
}

// answered reports whether err is the server's answer to a request, which leaves the connection
// usable. Any other error drops the connection.
func answered(err error) bool {
	for _, e := range []error{dbrpc.ErrTableReadOnly, dbrpc.ErrBadRequest, dbrpc.ErrArchiveTable,
		dbrpc.ErrInternal, dbrpc.ErrTooDeep, dbrpc.ErrArchiveAggregateUnsupported} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// Do runs fn with the client and a per-call deadline. An error that is not the server's answer
// closes the client; the next call dials again.
func (c *Conn) Do(ctx context.Context, fn func(context.Context, *dbrpc.Client) error) error {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	cl, err := c.client(ctx)
	if err != nil {
		return err
	}
	if err := fn(ctx, cl); err != nil {
		if !answered(err) {
			c.drop(cl)
		}
		return err
	}
	return nil
}

// Close closes the client, if one is open.
func (c *Conn) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.close != nil {
		c.close()
	}
	c.c, c.close = nil, nil
}
