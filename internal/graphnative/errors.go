package graphnative

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Class is how a caller must treat a failed query; graphstore maps each class
// to an explore sentinel.
type Class int

const (
	// ClassRejected is a query the engine refuses before running it:
	// unparseable, or naming an unknown table, property, variable or
	// function. Its message starts like the graph engine's ("Parser exception:",
	// "Binder exception:", "Catalog exception:").
	ClassRejected Class = iota
	// ClassReadOnly is a write, DDL, IO or procedure statement.
	ClassReadOnly
	// ClassInterrupted is a query stopped by its timeout or its context.
	ClassInterrupted
	// ClassRuntime is any other failure while the query ran, such as a
	// division by zero or a failed implicit cast.
	ClassRuntime
	// ClassResourceLimit is a query that outgrew a bound the engine keeps
	// on its resources: its memory pool or result cap (the buffer-pool
	// message), or the value nesting depth.
	ClassResourceLimit
)

// Error is every error a plan returns.
type Error struct {
	Class   Class
	Message string
}

func (e *Error) Error() string { return e.Message }

func newError(class Class, format string, args ...any) *Error {
	return &Error{Class: class, Message: fmt.Sprintf(format, args...)}
}

// ErrResultLimit is returned by Rows.Next when the result budget runs out.
var ErrResultLimit = errors.New("graphnative: result conversion budget exceeded")

// interruptedMessage is the graph engine's message for an interrupted query.
const interruptedMessage = "Interrupted."

// bufferFullMessage is the graph engine's message when a result outgrows its buffer
// pool; the executor uses it for a result over its cell cap.
const bufferFullMessage = "Buffer manager exception: Unable to allocate memory! The buffer pool is full and no memory could be freed!"

// recovered is the error a panic in Compile or Run becomes. A query failure
// is its own error; any other panic is a bug in the executor, logged with
// its stack and returned as a runtime failure of that one query, so a
// query cannot take the worker down.
func recovered(ctx context.Context, rec any) *Error {
	if qe, ok := rec.(queryError); ok {
		return qe.err
	}
	log.FromContext(ctx).Error().Interface("panic", rec).Bytes("stack", debug.Stack()).
		Msg("graphnative: query panicked")
	return newError(ClassRuntime, "Runtime exception: internal error: %v", rec)
}
