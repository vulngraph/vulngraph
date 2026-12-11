package graphnative

import (
	"errors"
	"fmt"
)

// Class is how a caller must treat a failed query. The classes are the ones
// graphstore's Ladybug engine sorts liblbug's errors into.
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
