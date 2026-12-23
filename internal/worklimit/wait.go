package worklimit

import (
	"context"
	"errors"
	"fmt"
)

// Slot contention can clear without another trip through the durable queue.
// Memory/telemetry refusals always return immediately for a snooze.
type deferral struct {
	reason      string
	waitForSlot bool
}

func (d *deferral) Error() string { return ErrDeferred.Error() + ": " + d.reason }
func (*deferral) Unwrap() error   { return ErrDeferred }

type waitTicket struct {
	order uint64
	// key names keyed work for the memory reserve; empty for everything else.
	key string
	// reserveRefused marks a waiter the reserve turned away. Later keyed
	// waiters with a claim queue behind it. Guarded by the controller's mutex.
	reserveRefused bool
	// priority is set for a Graph ticket that may pass waiting Bulk tickets.
	priority bool
}

func (c *Controller) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func (c *Controller) finishWait(class Class, ticket *waitTicket) {
	if ticket.order == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if waitingClass, ok := c.waiting[ticket]; !ok || waitingClass != class {
		return
	}
	delete(c.waiting, ticket)
	c.notifyLocked()
}

// awaitAdmission counts each admission returned to the queue once. A refusal
// that waits in process is not a deferral, however often it is retried.
func (c *Controller) awaitAdmission(waitCtx, ctx context.Context, class Class, key string) (context.Context, func(), error) {
	workCtx, release, err := c.waitForAdmission(waitCtx, ctx, class, key)
	if errors.Is(err, ErrDeferred) {
		c.countDeferral()
	}
	return workCtx, release, err
}

func (c *Controller) waitForAdmission(waitCtx, ctx context.Context, class Class, key string) (context.Context, func(), error) {
	ticket := &waitTicket{key: key, priority: class == Graph && AdmissionPriority(ctx)}
	defer c.finishWait(class, ticket)
	// Keep each execution's place until its caller cancels, resources refuse
	// it, or admission succeeds. Expiring a light wait during a heavy callback
	// would repeatedly put it behind newly arriving heavy jobs. Admission is
	// before Work, so these waiters hold no collected results or work transaction.
	// A snoozed job never reserves an otherwise empty execution slot.
	for {
		// Subscribe before checking: a release between the failed check and wait
		// must wake us instead of leaving a free worker idle until the timeout.
		c.mu.Lock()
		changed := c.changed
		c.mu.Unlock()
		if err := waitCtx.Err(); err != nil {
			return nil, nil, admissionError(err)
		}
		workCtx, release, err := c.tryAcquire(ctx, class, ticket)
		if err == nil {
			return workCtx, release, nil
		}
		var refusal *deferral
		if !errors.As(err, &refusal) {
			return nil, nil, admissionError(err)
		}
		if !refusal.waitForSlot {
			return nil, nil, err
		}
		select {
		case <-waitCtx.Done():
			return nil, nil, admissionError(waitCtx.Err())
		case <-changed:
		}
	}
}

// countedAdmissionError is admissionError for a refusal that is returned to the
// queue, which counts as one deferral.
func (c *Controller) countedAdmissionError(err error) error {
	err = admissionError(err)
	if errors.Is(err, ErrDeferred) {
		c.countDeferral()
	}
	return err
}

// A deadline spent waiting did not execute the job. Preserve deadline identity
// for direct callers, but let queue middleware defer without spending an attempt.
// Shutdown cancellation and errors after admission retain their normal policy.
func admissionError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: admission deadline: %w", ErrDeferred, err)
	}
	return err
}
