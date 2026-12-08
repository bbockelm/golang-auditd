package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/bbockelm/golang-auditd/query"
)

// Runner runs endpoints against a Querier, for the HTTP API and the MCP tools alike. Each call
// runs under its own deadline, and at most MaxConcurrent run at once; a call that cannot start
// before its deadline fails as busy. So a slow or failing HTCondorDB holds a bounded number of
// requests for a bounded time, and nothing else in the process waits on them.
type Runner struct {
	q       Querier
	timeout time.Duration
	slots   chan struct{}
	now     func() time.Time
	observe func(context.Context, Call)
}

// RunnerOptions configure a Runner.
type RunnerOptions struct {
	// Timeout bounds one call, waiting for a slot included (0: DefaultTimeout).
	Timeout time.Duration
	// MaxConcurrent bounds the calls running at once (0: DefaultMaxConcurrent).
	MaxConcurrent int
	// Now is the clock relative times are read against (time.Now by default).
	Now func() time.Time
	// Observe, when set, is told of every call after it ends.
	Observe func(context.Context, Call)
}

// Defaults of RunnerOptions.
const (
	DefaultTimeout       = time.Minute
	DefaultMaxConcurrent = 4
)

// Call is one finished call, for the access log.
type Call struct {
	Via      string // "api" or "mcp"
	Endpoint string
	Args     map[string][]string
	Status   int // the HTTP status it maps to
	Err      error
	Elapsed  time.Duration
}

// NewRunner returns a Runner over q.
func NewRunner(q Querier, o RunnerOptions) *Runner {
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.MaxConcurrent <= 0 {
		o.MaxConcurrent = DefaultMaxConcurrent
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Runner{q: q, timeout: o.Timeout, slots: make(chan struct{}, o.MaxConcurrent), now: o.Now, observe: o.Observe}
}

// ErrBusy is a call that found no free slot before its deadline.
var ErrBusy = errors.New("too many audit queries are running; try again shortly")

// Run decodes args and calls the endpoint's Querier method.
func (r *Runner) Run(ctx context.Context, e *Endpoint, args map[string][]string, via string) (res any, err error) {
	start := time.Now()
	defer func() {
		if r.observe != nil {
			r.observe(ctx, Call{Via: via, Endpoint: e.Name, Args: args, Status: StatusOf(err), Err: err,
				Elapsed: time.Since(start)})
		}
	}()
	req, err := e.decode(args, r.now())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	select {
	case r.slots <- struct{}{}:
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, ErrBusy
		}
		return nil, ctx.Err()
	}
	defer func() { <-r.slots }()
	return e.call(ctx, r.q, req)
}

// StatusOf maps a call's error to an HTTP status: 400 for a request refused as asked, 404 when
// auditd keeps no inventory, 503 when busy, 504 past the deadline, 502 for any other failure of
// the HTCondorDB.
func StatusOf(err error) int {
	var pe *ParamError
	switch {
	case err == nil:
		return http.StatusOK
	case errors.As(err, &pe), query.IsRequestError(err):
		return http.StatusBadRequest
	case errors.Is(err, query.ErrNoInventory):
		return http.StatusNotFound
	case errors.Is(err, ErrBusy):
		return http.StatusServiceUnavailable
	case errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout
	case errors.Is(err, context.Canceled):
		return 499 // the client went away
	}
	return http.StatusBadGateway
}
