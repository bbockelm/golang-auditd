package query

import (
	"errors"
	"fmt"
)

// RequestError is a request the Querier refuses as asked: a bad mode, field, cursor or filter,
// or a missing argument. Asking again the same way is refused the same way. Any other error is the
// HTCondorDB's or the connection's.
type RequestError struct{ Err error }

func (e *RequestError) Error() string { return e.Err.Error() }
func (e *RequestError) Unwrap() error { return e.Err }

// invalid returns a RequestError.
func invalid(format string, args ...any) error {
	return &RequestError{Err: fmt.Errorf(format, args...)}
}

// IsRequestError reports whether err is a refused request.
func IsRequestError(err error) bool {
	var re *RequestError
	return errors.As(err, &re)
}
