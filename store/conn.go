// Package store is auditd's side of its HTCondorDB: the dbrpc connection, the audit and
// audit_sources tables, the de-duplicating archive writer, and the cursor kept in each source's
// audit_sources row.
package store

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/cedar/stream"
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

	timeouts atomic.Int32 // calls in a row that ran past their deadline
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

// Rejected reports whether err is the HTCondorDB's refusal of one request -- the server answered,
// or the request could not be sent as framed -- which leaves the connection usable. Retrying the
// same request is refused the same way.
func Rejected(err error) bool {
	var se *dbrpc.ServerError
	return errors.As(err, &se) || errors.Is(err, dbrpc.ErrBadRequest) || errors.Is(err, dbrpc.ErrFrameTooLarge) ||
		errors.Is(err, dbrpc.ErrTableReadOnly) || errors.Is(err, dbrpc.ErrTooDeep)
}

// maxTimeouts is how many calls in a row may time out before the connection is taken to be
// wedged and dialed again.
const maxTimeouts = 3

// Do runs fn with the client and a per-call deadline. A failure of the connection itself closes
// the client, and the next call dials again; the server's refusal of one request does not, and
// neither does one call running past its deadline (several in a row do), so one slow or refused
// request never fails the calls sharing the client.
//
// A connection whose resumed CEDAR session the server could not decrypt
// (stream.ErrResumedSessionRejected) is dialed again at once and fn run once more: the server
// ran nothing on that connection, and cedar has dropped the session, so the new connection
// authenticates afresh.
func (c *Conn) Do(ctx context.Context, fn func(context.Context, *dbrpc.Client) error) error {
	cctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	cl, err := c.client(cctx)
	if err != nil {
		return err
	}
	err = fn(cctx, cl)
	if errors.Is(err, stream.ErrResumedSessionRejected) && cctx.Err() == nil {
		c.drop(cl)
		if cl, err = c.client(cctx); err != nil {
			return err
		}
		err = fn(cctx, cl)
	}
	switch {
	case err == nil:
		c.timeouts.Store(0)
		return nil
	case Rejected(err):
		c.timeouts.Store(0)
	case ctx.Err() != nil:
		// The caller gave up; that says nothing about the connection.
	case errors.Is(err, context.DeadlineExceeded):
		if c.timeouts.Add(1) >= maxTimeouts {
			c.timeouts.Store(0)
			c.drop(cl)
		}
	default:
		c.drop(cl)
	}
	return err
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
