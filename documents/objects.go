package documents

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.uber.org/zap"

	"github.com/signbyte/document-store/store"
)

const (
	// removalTimeout bounds one removal from the file store, which does not end
	// with the request that asked for it.
	removalTimeout = 10 * time.Second

	// A write to the file store may take putBase, and a second for every
	// putBytesPerSecond of the file: enough for the largest file at a rate far
	// below that of a store that works.
	putBase           = 30 * time.Second
	putBytesPerSecond = 1 << 20
)

// Stop says that the service is stopping: a removal under way is given up, and
// no other is tried.
func (s *Service) Stop() { s.stop() }

// Stopping tells whether Stop was called.
func (s *Service) Stopping() bool { return s.stopping.Err() != nil }

func (s *Service) putLimit(size int) time.Duration {
	return s.putBase + time.Duration(size)*time.Second/putBytesPerSecond
}

// put writes a new object, within the time its size allows. A write that failed
// may have stored it all the same, and no record will point at it, so it is
// removed; a store that did not answer in time is not asked to.
func (s *Service) put(ctx context.Context, key string, data []byte) error {
	limited, cancel := context.WithTimeout(ctx, s.putLimit(len(data)))
	defer cancel()

	err := s.blob.Put(limited, key, data)
	if err == nil {
		return nil
	}
	if errors.Is(limited.Err(), context.DeadlineExceeded) {
		s.log.Error("the file store did not answer a write: an object may be left that no record points at",
			zap.String("object_key", key), zap.Error(err))
	} else {
		s.discard(ctx, key)
	}

	return fmt.Errorf("documents: store the file: %w: %w", ErrUnavailable, err)
}

// discardUnwritten removes the new object of a write that failed, unless the
// write may have been carried out: then a record may point at the object, and it
// stays for an operator to look at.
func (s *Service) discardUnwritten(ctx context.Context, key string, err error) {
	if errors.Is(err, store.ErrOutcomeUnknown) {
		s.log.Error("kept a stored object: it is not known whether a record points at it",
			zap.String("object_key", key), zap.Error(err))

		return
	}
	s.discard(ctx, key)
}

// discard removes an object no record points at. A caller that has gone does not
// stop the removal; a service that is stopping names the object and leaves it.
func (s *Service) discard(ctx context.Context, key string) {
	if s.Stopping() {
		s.log.Error("left a stored object no record points at: the service is stopping",
			zap.String("object_key", key))

		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), removalTimeout)
	defer cancel()
	defer context.AfterFunc(s.stopping, cancel)()

	if err := s.blob.Delete(ctx, key); err != nil {
		s.log.Error("could not remove a stored object no record points at",
			zap.String("object_key", key), zap.Error(err))
	}
}
