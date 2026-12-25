package documentstore

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"

	"github.com/signbyte/document-store/store"
)

// closingStore answers as a database pool does once it is closed: not at all.
type closingStore struct {
	store.Store
	closed atomic.Bool
}

func (s *closingStore) Close() { s.closed.Store(true) }

func (s *closingStore) Ping(ctx context.Context) error {
	if s.closed.Load() {
		return errors.New("closed")
	}

	return s.Store.Ping(ctx)
}

// A request still being served when the service is stopped still has its store,
// and ends well.
func TestStopLetsARequestInFlightEndWell(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	qt.Assert(t, qt.IsNil(err))
	addr := l.Addr().String()
	qt.Assert(t, qt.IsNil(l.Close()))

	t.Setenv("SERVER_URLS", "http://"+addr)
	app := TestApp(t)
	app.store = &closingStore{Store: app.store}

	entered, release := make(chan struct{}), make(chan struct{})
	app.Get("/testonly/read", func(ctx *azugo.Context) {
		close(entered)
		<-release
		if err := app.Store().Ping(context.Background()); err != nil {
			ctx.StatusCode(http.StatusInternalServerError)

			return
		}
		ctx.Text("read")
	})

	started := make(chan error, 1)
	go func() { started <- app.Start() }()
	waitFor(t, func() bool { return dials(addr) })

	answered := make(chan error, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/testonly/read")
		if err == nil {
			err = resp.Body.Close()
			if err == nil && resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("answered %d", resp.StatusCode)
			}
		}
		answered <- err
	}()
	<-entered

	stopped := make(chan struct{})
	go func() {
		app.Stop()
		close(stopped)
	}()
	// The stop is under way once no new connection is taken.
	waitFor(t, func() bool { return !dials(addr) })
	close(release)

	<-stopped
	qt.Check(t, qt.IsNil(<-answered))
	qt.Check(t, qt.IsNil(<-started))
}

func dials(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()

	return true
}

func waitFor(t *testing.T, done func() bool) {
	t.Helper()

	for end := time.Now().Add(10 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		qt.Assert(t, qt.IsTrue(time.Now().Before(end)), qt.Commentf("timed out"))
	}
}
