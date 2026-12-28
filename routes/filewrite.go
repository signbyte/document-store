package routes

import (
	"errors"
	"io"
	"iter"
	"strconv"
	"strings"
	"sync"
	"time"

	"azugo.io/azugo"
	"github.com/valyala/fasthttp"

	"github.com/gmb-lib/go-authbyte/claims"
	pkerrors "github.com/gmb-lib/go-platform-kit/errors"
)

// The routes that answer a stored file's bytes hold the whole decrypted file in memory
// until the last byte has been written, and the write goes at the speed of whoever reads
// it. Three things keep that from being used to hold the store's memory, or every slot of
// it: the number of writes that may run at once is capped, and so is the number one
// person may run (a slot each), and each write's deadline moves only while the reader
// keeps a minimum rate.

const (
	// fileWriteChunk is the most handed to the connection in one read of the file.
	fileWriteChunk = 64 << 10

	// fileBusyRetryAfter is what a refused request is told to wait, in seconds, before
	// it asks again.
	fileBusyRetryAfter = 5
)

// errFileWriteTooSlow ends a write whose window passed without the minimum rate, or whose
// ceiling was reached.
var errFileWriteTooSlow = errors.New("the write of the file did not keep up its minimum rate within its window")

// personWrites counts the writes each person has running. A person is a token's subject
// within its tenant; a service subject is never counted here.
type personWrites struct {
	mu  sync.Mutex
	n   map[string]int
	max int
}

func newPersonWrites(max int) *personWrites {
	return &personWrites{n: map[string]int{}, max: max}
}

// take counts one more write for key, or refuses when the person already has max.
func (p *personWrites) take(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n[key] >= p.max {
		return false
	}
	p.n[key]++

	return true
}

// give counts one write fewer for key.
func (p *personWrites) give(key string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n[key] <= 1 {
		delete(p.n, key)

		return
	}
	p.n[key]--
}

// personKey is the key the per-person count is kept under, and whether the request has
// one: the token's subject within its tenant, when the subject is a person. A service
// subject (it starts with svc:) has none: it is counted only against the whole.
func personKey(ctx *azugo.Context) (string, bool) {
	sub := ctx.User().ID()
	if sub == "" || strings.HasPrefix(sub, claims.ServiceSubjectPrefix) {
		return "", false
	}

	return ctx.User().ClaimValue(claims.ClaimTenant) + "\x00" + sub, true
}

// fileSlot is the right to run one write of a file's bytes: one of FILE_WRITES_MAX and,
// for a person, one of that person's FILE_WRITES_PER_PERSON. It is released once, by
// whoever ends the write: the body when its writer closes it, or the handler when the
// request fails before the body is handed over.
type fileSlot struct {
	once    sync.Once
	ch      chan struct{}
	persons *personWrites
	person  string
	counted bool
}

func (s *fileSlot) release() {
	s.once.Do(func() {
		<-s.ch
		if s.counted {
			s.persons.give(s.person)
		}
	})
}

// acquireFileSlot takes a slot for a write of file bytes, or refuses the request before
// the file is loaded: 503 with a Retry-After. A person is held to FILE_WRITES_PER_PERSON
// as well as to the whole; a service only to the whole. The caller releases the slot on
// every path that does not hand it to serveFileBytes.
func (r *router) acquireFileSlot(ctx *azugo.Context) (*fileSlot, bool) {
	slot := &fileSlot{ch: r.fileSlots, persons: r.personWrites}

	if key, ok := personKey(ctx); ok {
		if !r.personWrites.take(key) {
			r.refuseFileWrite(ctx)

			return nil, false
		}
		slot.person, slot.counted = key, true
	}

	select {
	case r.fileSlots <- struct{}{}:
		return slot, true
	default:
	}

	if slot.counted {
		r.personWrites.give(slot.person)
	}
	r.refuseFileWrite(ctx)

	return nil, false
}

// refuseFileWrite answers a byte request over a cap.
func (r *router) refuseFileWrite(ctx *azugo.Context) {
	ctx.Error(retryError{error: pkerrors.NewProblem("err:document:unavailable",
		pkerrors.WithStatus(fasthttp.StatusServiceUnavailable),
		pkerrors.WithTitle("Document service busy"),
		pkerrors.WithPublicDetail("too many files are being sent at once; try again shortly"))})
}

// retryError is a refusal worth sending again, as of a byte request over a cap or of a read
// while storage is unavailable: a problem that also carries the Retry-After header,
// which the renderer writes (it resets the response's headers, so a header set before the
// error would be lost).
type retryError struct{ error }

func (e retryError) Unwrap() error { return e.error }

// ErrorHeaders implements azugo.ErrorHeaders.
func (retryError) ErrorHeaders() iter.Seq2[string, string] {
	return func(yield func(string, string) bool) {
		yield(fasthttp.HeaderRetryAfter, strconv.Itoa(fileBusyRetryAfter))
	}
}

// serveFileBytes answers data as the body of the response, through a body that hands
// the connection at most fileWriteChunk bytes at a time and moves the write's deadline
// only while the reader keeps its minimum rate (see pacedBody). It takes over the slot:
// the body releases it when the writer closes it. The Content-Length is the file's length.
func (r *router) serveFileBytes(ctx *azugo.Context, slot *fileSlot, data []byte) {
	if len(data) == 0 {
		slot.release()
		ctx.Raw(data)

		return
	}

	cfg := r.Config()
	start := time.Now()
	body := &pacedBody{
		rc:       ctx.Context(),
		data:     data,
		window:   cfg.FileWriteStall,
		minBytes: max(1, int64(float64(cfg.FileWriteMinRate)*cfg.FileWriteStall.Seconds())),
		ceiling:  start.Add(cfg.FileWriteTimeout),
		slot:     slot,
	}
	// The header is written before the first read of the body: it gets the first window.
	body.restart(start)
	ctx.Response().SetBodyStream(body, len(data))
}

// pacedBody is an in-memory file as the body of a response. Each read hands out at most
// fileWriteChunk bytes. The write has a window of FILE_WRITE_STALL, with a deadline at its
// end: when at least FILE_WRITE_MIN_RATE times the window's length in bytes have been
// handed out since the window began, a new window begins and the deadline moves to its
// end, never past the ceiling (FILE_WRITE_TIMEOUT). A reader slower than that rate is cut
// at the end of its window, one at or above it is served to the end or the ceiling. The
// writer closes the body, which releases the slot and drops the file.
type pacedBody struct {
	rc       *fasthttp.RequestCtx
	data     []byte
	window   time.Duration
	minBytes int64
	ceiling  time.Time
	slot     *fileSlot

	deadline time.Time
	handed   int64
}

// restart begins a window at now: the deadline is a window from now, or the ceiling when
// that is sooner, and nothing has been handed out in it yet.
func (b *pacedBody) restart(now time.Time) {
	b.deadline = now.Add(b.window)
	if b.deadline.After(b.ceiling) {
		b.deadline = b.ceiling
	}
	b.handed = 0
	_ = b.rc.SetWriteDeadline(b.deadline)
}

// Read hands on the next piece of the file.
func (b *pacedBody) Read(p []byte) (int, error) {
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	now := time.Now()
	if !now.Before(b.deadline) {
		return 0, errFileWriteTooSlow
	}

	n := copy(p[:min(len(p), fileWriteChunk)], b.data)
	b.data = b.data[n:]
	b.handed += int64(n)
	if b.handed >= b.minBytes {
		b.restart(now)
	}

	return n, nil
}

// Close ends the write: the slot is released and the file is dropped.
func (b *pacedBody) Close() error {
	b.data = nil
	b.slot.release()

	return nil
}
