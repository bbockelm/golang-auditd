package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/dbrpc"
	"github.com/htcondor/cedar/stream"

	"github.com/bbockelm/golang-auditd/internal/dbtest"
)

// rejectedConn is a transport whose first read fails as cedar's does when the server could not
// decrypt a resumed session.
type rejectedConn struct{ dbrpc.MsgConn }

func (rejectedConn) ReadMsg() ([]byte, error) {
	return nil, fmt.Errorf("failed to read frame header: %w: EOF", stream.ErrResumedSessionRejected)
}

// The server rejected the session the first connection resumed: Do dials again and runs the call
// on the new connection, once, and the caller sees it succeed.
func TestDoRetriesRejectedSessionOnce(t *testing.T) {
	srv := dbtest.Start(t)
	dials := 0
	dial := func(ctx context.Context) (*dbrpc.Client, func(), error) {
		dials++
		if dials > 1 {
			return srv.Dial(ctx)
		}
		a, b := net.Pipe()
		go func() {
			buf := make([]byte, 4096)
			for {
				if _, err := b.Read(buf); err != nil {
					return
				}
			}
		}()
		c := dbrpc.NewClient(rejectedConn{dbrpc.NewStreamConn(a)})
		return c, func() { _ = c.Close(); _ = b.Close() }, nil
	}
	conn := NewConn(dial, 5*time.Second)
	defer conn.Close()

	calls := 0
	err := conn.Do(context.Background(), func(ctx context.Context, c *dbrpc.Client) error {
		calls++
		_, err := c.Tables(ctx)
		return err
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if calls != 2 || dials != 2 {
		t.Fatalf("calls %d, dials %d; want the call retried once on a second connection", calls, dials)
	}
}

// A connection failing any other way is not retried: the next call dials again, as before.
func TestDoDoesNotRetryOtherFailures(t *testing.T) {
	dials := 0
	broken := errors.New("broken")
	dial := func(context.Context) (*dbrpc.Client, func(), error) {
		dials++
		a, b := net.Pipe()
		_ = b.Close()
		c := dbrpc.NewClient(dbrpc.NewStreamConn(a))
		return c, func() { _ = c.Close() }, nil
	}
	conn := NewConn(dial, 5*time.Second)
	defer conn.Close()
	calls := 0
	_ = conn.Do(context.Background(), func(context.Context, *dbrpc.Client) error {
		calls++
		return broken
	})
	if calls != 1 || dials != 1 {
		t.Fatalf("calls %d, dials %d; want one call on one connection", calls, dials)
	}
}
