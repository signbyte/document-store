package routes

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"azugo.io/azugo"
	asice "github.com/gmb-lib/go-asice"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	api "github.com/signbyte/document-store"
)

// pipeListener is a listener over net.Pipe: a connection with no buffer, so a write
// to it blocks until the other side reads. That is what a slow reader looks like to the
// server, without depending on a socket's kernel buffers.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })

	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

func (l *pipeListener) dial() net.Conn {
	client, server := net.Pipe()
	l.conns <- server

	return client
}

// slowReader reads at most chunk bytes at a time and waits pause before each read.
type slowReader struct {
	r     io.Reader
	chunk int
	pause time.Duration
}

func (s slowReader) Read(p []byte) (int, error) {
	time.Sleep(s.pause)
	if len(p) > s.chunk {
		p = p[:s.chunk]
	}

	return s.r.Read(p)
}

// serverWriteTimeout is the server's write timeout in these tests: far shorter than the
// 10 seconds of a deployment, so a read slower than it takes well under a second.
const serverWriteTimeout = 300 * time.Millisecond

// pipeServer serves the application behind a server whose write timeout is
// serverWriteTimeout, over a listener whose connections have no buffer.
func pipeServer(t *testing.T, app *api.App) *pipeListener {
	t.Helper()

	ln := newPipeListener()
	srv := &fasthttp.Server{Handler: app.Handler, WriteTimeout: serverWriteTimeout, NoDefaultServerHeader: true}
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = srv.Serve(ln)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = srv.Shutdown()
		<-served
	})

	return ln
}

// openGet sends a GET for path as the person owner-1, holding the read scope, and answers
// the connection; nothing is read from it yet.
func openGet(t *testing.T, ln *pipeListener, path string) net.Conn {
	t.Helper()

	return openGetAs(t, ln, path, "owner-1", "")
}

// openGetAs is openGet as the given subject, in the given tenant (none when empty).
func openGetAs(t *testing.T, ln *pipeListener, path, sub, tenant string) net.Conn {
	t.Helper()

	conn := ln.dial()
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	req := "GET " + path + " HTTP/1.1\r\nHost: store\r\nConnection: close\r\n" +
		"X-Test-Scopes: " + scopeRead + "\r\nX-Test-Sub: " + sub + "\r\n"
	if tenant != "" {
		req += "X-Test-Tenant: " + tenant + "\r\n"
	}
	_, err := conn.Write([]byte(req + "\r\n"))
	qt.Assert(t, qt.IsNil(err))

	return conn
}

// slowGet asks for path and reads the answer slowly: at most 32 KiB every 5 ms, which for
// the pieces the server writes (a few KiB each) makes a 1 MiB body take over a second,
// four times the server's write timeout. It returns what was read and the read's error.
func slowGet(t *testing.T, ln *pipeListener, path string) (*http.Response, []byte, error) {
	t.Helper()

	return pacedGet(t, ln, path, 5*time.Millisecond)
}

// pacedGet is slowGet with the given pause before each read: for the pieces the server
// writes (4 KiB or so) a pause of 5 ms is about 800 KB a second, 100 ms about 40 KB.
func pacedGet(t *testing.T, ln *pipeListener, path string, pause time.Duration) (*http.Response, []byte, error) {
	t.Helper()

	conn := openGet(t, ln, path)
	resp, err := http.ReadResponse(bufio.NewReader(slowReader{r: conn, chunk: 32 << 10, pause: pause}), nil)
	qt.Assert(t, qt.IsNil(err))
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)

	return resp, body, err
}

// stalledGet asks for path and reads only the answer's header, then stops reading: the
// server is left holding a write nobody is taking. It answers the response and its
// reader, to be read on when the test wants the stall to end.
func stalledGet(t *testing.T, ln *pipeListener, path string) (*http.Response, *bufio.Reader) {
	t.Helper()

	return stalledGetAs(t, ln, path, "owner-1", "")
}

// stalledGetAs is stalledGet as the given subject, in the given tenant.
func stalledGetAs(t *testing.T, ln *pipeListener, path, sub, tenant string) (*http.Response, *bufio.Reader) {
	t.Helper()

	conn := openGetAs(t, ln, path, sub, tenant)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode, http.StatusOK))
	t.Cleanup(func() { _ = resp.Body.Close() })

	return resp, br
}

func megabyte() []byte {
	data := make([]byte, 1<<20)
	for i := range data {
		data[i] = byte(i * 31)
	}

	return data
}

func slowApp(t *testing.T) (*api.App, *azugo.TestApp) {
	t.Helper()
	app := api.TestApp(t)
	qt.Assert(t, qt.IsNil(Init(app)))
	ta := azugo.NewTestApp(app.App)
	ta.Start(t)
	t.Cleanup(ta.Stop)

	return app, ta
}

// quickGet reads path through the in-process test client as the person owner-1, holding the
// read scope.
func quickGet(t *testing.T, ta *azugo.TestApp, path string) *fasthttp.Response {
	t.Helper()

	return quickGetAs(t, ta, path, "owner-1", "")
}

// quickGetAs is quickGet as the given subject, in the given tenant (none when empty).
func quickGetAs(t *testing.T, ta *azugo.TestApp, path, sub, tenant string) *fasthttp.Response {
	t.Helper()
	tc := ta.TestClient()
	opts := []azugo.TestClientOption{tc.WithHeader("X-Test-Scopes", scopeRead), tc.WithHeader("X-Test-Sub", sub)}
	if tenant != "" {
		opts = append(opts, tc.WithHeader("X-Test-Tenant", tenant))
	}
	resp, err := tc.Get(path, opts...)
	qt.Assert(t, qt.IsNil(err))

	return resp
}

// waitForSlot asks for path as owner-1 until it is not refused as busy, and answers how
// long that took.
func waitForSlot(t *testing.T, ta *azugo.TestApp, path string, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < within {
		resp := quickGet(t, ta, path)
		code := resp.StatusCode()
		fasthttp.ReleaseResponse(resp)
		if code != fasthttp.StatusServiceUnavailable {
			return time.Since(start)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the slot was not released within %s", within)

	return 0
}

// A caller that reads a 1 MiB file slowly, over more than the server's write timeout and
// more than the stall, still receives it whole: the write's deadline moves while bytes flow.
func TestSlowReaderReceivesAWholeFile(t *testing.T) {
	t.Setenv("FILE_WRITE_STALL", "400ms")
	app, ta := slowApp(t)
	data := megabyte()
	ing := ingestDoc(t, ta, "owner-1", "big.txt", data)

	start := time.Now()
	resp, body, err := slowGet(t, pipeServer(t, app), "/api/v1/documents/"+ing.ID+"/content")
	qt.Assert(t, qt.IsNil(err), qt.Commentf("the read failed after %s", time.Since(start)))
	qt.Check(t, qt.Equals(resp.StatusCode, http.StatusOK))
	qt.Check(t, qt.Equals(resp.ContentLength, int64(len(data))))
	qt.Check(t, qt.IsTrue(bytes.Equal(body, data)), qt.Commentf("got %d of %d bytes", len(body), len(data)))
	qt.Check(t, qt.IsTrue(time.Since(start) > 2*serverWriteTimeout), qt.Commentf("the read took %s: it must outlast the server's write timeout", time.Since(start)))
}

// The same for an inner file read out of a container.
func TestSlowReaderReceivesAWholeInnerFile(t *testing.T) {
	t.Setenv("FILE_WRITE_STALL", "400ms")
	app, ta := slowApp(t)
	data := megabyte()
	docs := []asice.File{{Name: "big.txt", Data: data}, {Name: "small.txt", Data: []byte("hello")}}
	containerID := assembleContainer(t, ta, "owner-1", docs, "SLOW")

	start := time.Now()
	resp, body, err := slowGet(t, pipeServer(t, app), "/api/v1/documents/"+containerID+"/data-objects/big.txt")
	qt.Assert(t, qt.IsNil(err), qt.Commentf("the read failed after %s", time.Since(start)))
	qt.Check(t, qt.Equals(resp.StatusCode, http.StatusOK))
	qt.Check(t, qt.IsTrue(bytes.Equal(body, data)), qt.Commentf("got %d of %d bytes", len(body), len(data)))
	qt.Check(t, qt.IsTrue(time.Since(start) > 2*serverWriteTimeout))
}

// A caller that stops reading is cut after about the stall, and the slot it held is released.
func TestStalledReaderIsCutAtTheStallAndTheSlotIsReleased(t *testing.T) {
	t.Setenv("FILE_WRITE_STALL", "300ms")
	t.Setenv("FILE_WRITES_MAX", "1")
	app, ta := slowApp(t)
	data := megabyte()
	ing := ingestDoc(t, ta, "owner-1", "big.txt", data)
	path := "/api/v1/documents/" + ing.ID + "/content"
	ln := pipeServer(t, app)

	resp, br := stalledGet(t, ln, path)
	stalledAt := time.Now()

	// While it is held, the only slot is taken.
	busy := quickGet(t, ta, path)
	qt.Check(t, qt.Equals(busy.StatusCode(), fasthttp.StatusServiceUnavailable))
	fasthttp.ReleaseResponse(busy)

	// The server gives up on the writer about the stall after it stopped taking bytes.
	freedAfter := waitForSlot(t, ta, path, 5*time.Second)
	cutAfter := time.Since(stalledAt)
	qt.Check(t, qt.IsTrue(cutAfter > 200*time.Millisecond), qt.Commentf("cut after %s: not before the stall", cutAfter))
	qt.Check(t, qt.IsTrue(cutAfter < 2*time.Second), qt.Commentf("cut after %s (the slot was free after %s): about the stall", cutAfter, freedAfter))

	// The stalled reader, when it reads on, gets a cut body and never a whole file.
	got, err := io.ReadAll(resp.Body)
	_ = br
	qt.Check(t, qt.IsNotNil(err), qt.Commentf("the stalled read must fail; got %d bytes", len(got)))
	qt.Check(t, qt.IsTrue(len(got) < len(data)))
}

// The ceiling still cuts a reader that keeps moving: FILE_WRITE_TIMEOUT is the whole
// write's limit, and the stall does not extend it.
func TestFileWriteTimeoutIsTheCeilingOfTheWrite(t *testing.T) {
	t.Setenv("FILE_WRITE_TIMEOUT", "300ms")
	t.Setenv("FILE_WRITE_STALL", "5s")
	app, ta := slowApp(t)
	data := megabyte()
	ing := ingestDoc(t, ta, "owner-1", "big.txt", data)

	start := time.Now()
	_, body, err := slowGet(t, pipeServer(t, app), "/api/v1/documents/"+ing.ID+"/content")
	qt.Check(t, qt.IsNotNil(err), qt.Commentf("a write over its ceiling must be cut; got %d bytes", len(body)))
	qt.Check(t, qt.IsTrue(time.Since(start) < 1500*time.Millisecond), qt.Commentf("cut after %s", time.Since(start)))
	qt.Check(t, qt.IsTrue(len(body) < len(data)))
}

// A reader below FILE_WRITE_MIN_RATE is cut at about the end of its window, though it keeps
// reading; the slot it held is free again. Here the rate is 200 KiB a second over a window
// of 300 ms, so 60 KiB must be handed out in each window, and the reader takes about 40 KB
// a second.
func TestReaderBelowTheMinimumRateIsCutAtAboutOneWindow(t *testing.T) {
	t.Setenv("FILE_WRITE_STALL", "300ms")
	t.Setenv("FILE_WRITE_MIN_RATE", "204800")
	t.Setenv("FILE_WRITES_MAX", "1")
	app, ta := slowApp(t)
	data := megabyte()
	ing := ingestDoc(t, ta, "owner-1", "big.txt", data)
	path := "/api/v1/documents/" + ing.ID + "/content"

	start := time.Now()
	_, body, err := pacedGet(t, pipeServer(t, app), path, 100*time.Millisecond)
	took := time.Since(start)
	qt.Check(t, qt.IsNotNil(err), qt.Commentf("a reader below the rate must be cut; got %d bytes", len(body)))
	qt.Check(t, qt.IsTrue(took > 200*time.Millisecond && took < 1500*time.Millisecond), qt.Commentf("cut after %s: about one window of 300ms", took))
	qt.Check(t, qt.IsTrue(len(body) < 100<<10), qt.Commentf("got %d bytes: no more than about a window's worth", len(body)))

	waitForSlot(t, ta, path, 5*time.Second)
}

// A reader at or above the rate is served whole over several windows: here about 800 KB a
// second against 200 KiB a second, so the deadline moves several times and the 1 MiB takes
// well over three windows.
func TestReaderAboveTheMinimumRateIsServedWholeOverSeveralWindows(t *testing.T) {
	t.Setenv("FILE_WRITE_STALL", "300ms")
	t.Setenv("FILE_WRITE_MIN_RATE", "204800")
	app, ta := slowApp(t)
	data := megabyte()
	ing := ingestDoc(t, ta, "owner-1", "big.txt", data)

	start := time.Now()
	resp, body, err := slowGet(t, pipeServer(t, app), "/api/v1/documents/"+ing.ID+"/content")
	qt.Assert(t, qt.IsNil(err), qt.Commentf("the read failed after %s", time.Since(start)))
	qt.Check(t, qt.Equals(resp.StatusCode, http.StatusOK))
	qt.Check(t, qt.IsTrue(bytes.Equal(body, data)))
	qt.Check(t, qt.IsTrue(time.Since(start) > 3*300*time.Millisecond), qt.Commentf("the read took %s: it must outlast three windows", time.Since(start)))
}

// A person is held to FILE_WRITES_PER_PERSON (4 by default) writes at once, keyed on the
// subject within the tenant: a fifth concurrent read by one person is refused, before the
// file is loaded, while another person, the same person in another tenant and a service
// subject are served. A service is counted only against the whole.
func TestPersonOverThePerPersonCapIsRefusedAndOthersAreServed(t *testing.T) {
	app, ta := slowApp(t)
	data := megabyte()
	mine := ingestDoc(t, ta, "person-a", "a.txt", data)
	theirs := ingestDoc(t, ta, "person-b", "b.txt", data)
	svc := ingestDoc(t, ta, "svc:reader", "s.txt", data)
	pathOf := func(id string) string { return "/api/v1/documents/" + id + "/content" }
	ln := pipeServer(t, app)

	var held []*http.Response
	for i := 0; i < 4; i++ {
		resp, _ := stalledGetAs(t, ln, pathOf(mine.ID), "person-a", "tenant-1")
		held = append(held, resp)
	}

	// The fifth by the same person in the same tenant: refused, though what it asks for
	// does not exist, so before anything is loaded.
	for _, p := range []string{pathOf(mine.ID), pathOf("does-not-exist"), "/api/v1/documents/does-not-exist/data-objects/x"} {
		refused := quickGetAs(t, ta, p, "person-a", "tenant-1")
		qt.Check(t, qt.Equals(refused.StatusCode(), fasthttp.StatusServiceUnavailable), qt.Commentf("%s: %s", p, refused.Body()))
		qt.Check(t, qt.Equals(string(refused.Header.Peek("Retry-After")), "5"))
		qt.Check(t, qt.StringContains(string(refused.Body()), "err:document:unavailable"))
		fasthttp.ReleaseResponse(refused)
	}

	// Another person, the same person under another tenant, and a service are served.
	for _, c := range []struct{ name, id, sub, tenant string }{
		{"another person", theirs.ID, "person-b", "tenant-1"},
		{"the same person in another tenant", mine.ID, "person-a", "tenant-2"},
		{"a service subject", svc.ID, "svc:reader", ""},
	} {
		resp := quickGetAs(t, ta, pathOf(c.id), c.sub, c.tenant)
		qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK), qt.Commentf("%s: %s", c.name, resp.Body()))
		fasthttp.ReleaseResponse(resp)
	}

	// A service is not held to the per-person count: more than four at once are served.
	for i := 0; i < 6; i++ {
		stalledGetAs(t, ln, pathOf(svc.ID), "svc:reader", "")
	}

	// One of the person's reads ends: the person is served again.
	got, err := io.ReadAll(held[0].Body)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(bytes.Equal(got, data)))
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp := quickGetAs(t, ta, pathOf(mine.ID), "person-a", "tenant-1")
		code := resp.StatusCode()
		fasthttp.ReleaseResponse(resp)
		if code == fasthttp.StatusOK {
			break
		}
		qt.Assert(t, qt.IsTrue(time.Now().Before(deadline)), qt.Commentf("the person's slot was not released"))
		time.Sleep(20 * time.Millisecond)
	}
}

// A person's slot is released when a write is cut, and when the whole's cap refuses the
// request after the person's was counted: with one per person, any leak would refuse the
// person's next request.
func TestPersonsSlotIsReleasedWhenCutAndWhenTheWholeRefuses(t *testing.T) {
	t.Setenv("FILE_WRITE_STALL", "300ms")
	t.Setenv("FILE_WRITES_MAX", "1")
	t.Setenv("FILE_WRITES_PER_PERSON", "1")
	app, ta := slowApp(t)
	data := megabyte()
	a := ingestDoc(t, ta, "person-a", "a.txt", data)
	b := ingestDoc(t, ta, "person-b", "b.txt", data)
	pathOf := func(id string) string { return "/api/v1/documents/" + id + "/content" }
	ln := pipeServer(t, app)

	// Person b holds the only slot of the whole. Person a is refused three times: each time
	// the person's count was taken and must be given back.
	respB, _ := stalledGetAs(t, ln, pathOf(b.ID), "person-b", "")
	for i := 0; i < 3; i++ {
		refused := quickGetAs(t, ta, pathOf(a.ID), "person-a", "")
		qt.Check(t, qt.Equals(refused.StatusCode(), fasthttp.StatusServiceUnavailable))
		fasthttp.ReleaseResponse(refused)
	}
	got, err := io.ReadAll(respB.Body)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(len(got), len(data)))

	// Person a is served twice in a row: no count was left behind.
	for i := 0; i < 2; i++ {
		waitForSlotAs(t, ta, pathOf(a.ID), "person-a", 5*time.Second)
	}

	// Person a's own write is cut for stalling: the count is released too.
	_, _ = stalledGetAs(t, ln, pathOf(a.ID), "person-a", "")
	waitForSlotAs(t, ta, pathOf(a.ID), "person-a", 5*time.Second)
	waitForSlotAs(t, ta, pathOf(a.ID), "person-a", 5*time.Second)
}

// waitForSlotAs asks for path as sub until it is not refused as busy.
func waitForSlotAs(t *testing.T, ta *azugo.TestApp, path, sub string, within time.Duration) {
	t.Helper()
	start := time.Now()
	for time.Since(start) < within {
		resp := quickGetAs(t, ta, path, sub, "")
		code := resp.StatusCode()
		fasthttp.ReleaseResponse(resp)
		if code != fasthttp.StatusServiceUnavailable {
			qt.Assert(t, qt.Equals(code, fasthttp.StatusOK))

			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the slot was not released within %s", within)
}

// A byte request over FILE_WRITES_MAX is refused before the file is loaded, 503 with a
// Retry-After and the problem's code; it succeeds once a slot is free.
func TestRequestOverTheCapIsRefusedAndSucceedsWhenASlotFrees(t *testing.T) {
	t.Setenv("FILE_WRITES_MAX", "2")
	app, ta := slowApp(t)
	data := megabyte()
	ing := ingestDoc(t, ta, "owner-1", "big.txt", data)
	path := "/api/v1/documents/" + ing.ID + "/content"
	ln := pipeServer(t, app)

	resp1, _ := stalledGet(t, ln, path)
	resp2, _ := stalledGet(t, ln, path)

	// The +1 request: refused, though what it asks for does not exist — so refused before
	// anything is loaded.
	for _, p := range []string{path, "/api/v1/documents/does-not-exist/content", "/api/v1/documents/does-not-exist/data-objects/x"} {
		refused := quickGet(t, ta, p)
		qt.Check(t, qt.Equals(refused.StatusCode(), fasthttp.StatusServiceUnavailable), qt.Commentf("%s: %s", p, refused.Body()))
		qt.Check(t, qt.Equals(string(refused.Header.Peek("Retry-After")), "5"))
		qt.Check(t, qt.StringContains(string(refused.Body()), "err:document:unavailable"))
		fasthttp.ReleaseResponse(refused)
	}

	// A caller without the scope is refused for the scope, whatever the load.
	tc := ta.TestClient()
	forbidden, err := tc.Get(path, tc.WithHeader("X-Test-Scopes", scopeWrite), tc.WithHeader("X-Test-Sub", "owner-1"))
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Not(qt.Equals(forbidden.StatusCode(), fasthttp.StatusServiceUnavailable)))
	fasthttp.ReleaseResponse(forbidden)

	// One of the held writes ends: its reader takes the rest. The next request succeeds.
	got, err := io.ReadAll(resp1.Body)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(bytes.Equal(got, data)))
	waitForSlot(t, ta, path, 5*time.Second)

	_ = resp2
}

// A slot is released on every path that ends a write or fails a request: a missing
// document, an inner file that is not there, a document that is not a container, a read the
// download freeze refuses, a cut write and a whole one. The request is made by a person, so
// it takes a slot of the whole and one of the person's; with one of either, any leak would
// refuse the request after it, and each is tried alone.
func TestSlotIsReleasedOnEveryPath(t *testing.T) {
	for name, limits := range map[string][2]string{
		"the whole's slot":  {"1", "64"},
		"the person's slot": {"16", "1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("FILE_WRITES_MAX", limits[0])
			t.Setenv("FILE_WRITES_PER_PERSON", limits[1])
			slotsAreReleasedOnEveryPath(t)
		})
	}
}

func slotsAreReleasedOnEveryPath(t *testing.T) {
	t.Helper()
	_, ta := slowApp(t)

	docs := sampleDocs()
	containerID := assembleContainer(t, ta, "owner-1", docs, "FIRST")
	plain := ingestDoc(t, ta, "owner-1", "hello.txt", []byte("hello eIDAS"))
	contentOf := func(id string) string { return "/api/v1/documents/" + id + "/content" }
	extractOf := func(id, name string) string { return "/api/v1/documents/" + id + "/data-objects/" + name }

	tc := ta.TestClient()
	resp, err := tc.Post("/api/v1/documents/"+containerID+"/result-freeze", []byte(`{"frozen":true}`),
		tc.WithHeader("Content-Type", "application/json"),
		tc.WithHeader("X-Test-Scopes", scopeGrant),
		tc.WithHeader("X-Test-Sub", "svc:envelope"))
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusNoContent))
	fasthttp.ReleaseResponse(resp)

	for _, c := range []struct {
		name string
		path string
		want int
	}{
		{"a missing document", contentOf("does-not-exist"), fasthttp.StatusNotFound},
		{"a missing document's inner file", extractOf("does-not-exist", "x"), fasthttp.StatusNotFound},
		{"a document that is not a container", extractOf(plain.ID, "x"), fasthttp.StatusUnprocessableEntity},
		{"a read the freeze refuses", contentOf(containerID), fasthttp.StatusConflict},
		{"an inner read the freeze refuses", extractOf(containerID, docs[0].Name), fasthttp.StatusConflict},
		{"an inner file that is not there", extractOf(containerID, "nope.txt") + "?conduit=review", fasthttp.StatusNotFound},
		{"a whole content read", contentOf(plain.ID), fasthttp.StatusOK},
		{"a whole inner read", extractOf(containerID, docs[0].Name) + "?conduit=review", fasthttp.StatusOK},
	} {
		for round := 0; round < 3; round++ {
			resp := quickGet(t, ta, c.path)
			qt.Check(t, qt.Equals(resp.StatusCode(), c.want), qt.Commentf("%s, round %d: %s", c.name, round, resp.Body()))
			fasthttp.ReleaseResponse(resp)
		}
	}

	// The cut path is proved by TestStalledReaderIsCutAtTheStallAndTheSlotIsReleased.
}

func TestFileWriteSettingsDefaults(t *testing.T) {
	app := api.TestApp(t)

	qt.Check(t, qt.Equals(app.Config().FileWriteTimeout, 10*time.Minute))
	qt.Check(t, qt.Equals(app.Config().FileWriteStall, 30*time.Second))
	qt.Check(t, qt.Equals(app.Config().FileWritesMax, 16))
	qt.Check(t, qt.Equals(app.Config().FileWriteMinRate, int64(16384)))
	qt.Check(t, qt.Equals(app.Config().FileWritesPerPerson, 4))
}

func TestFileWriteSettingsAreRefusedOutOfRange(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"a zero timeout":              {"FILE_WRITE_TIMEOUT": "0s"},
		"a zero stall":                {"FILE_WRITE_STALL": "0s"},
		"no writes":                   {"FILE_WRITES_MAX": "0"},
		"too many":                    {"FILE_WRITES_MAX": "257"},
		"negative":                    {"FILE_WRITES_MAX": "-1"},
		"a zero rate":                 {"FILE_WRITE_MIN_RATE": "0"},
		"a rate over 10 MiB a second": {"FILE_WRITE_MIN_RATE": "10485761"},
		"no writes for a person":      {"FILE_WRITES_PER_PERSON": "0"},
		"too many for a person":       {"FILE_WRITES_PER_PERSON": "65"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("METRICS_ENABLED", "false")
			t.Setenv("SERVICE_NAME", "document-store")
			t.Setenv("ENVIRONMENT", "development")
			t.Setenv("AUTH_ISSUER_URL", "http://localhost:8080")
			t.Setenv("SERVICE_AUDIENCE", "svc:document")
			for k, v := range env {
				t.Setenv(k, v)
			}

			_, err := api.New(nil, "0.0.0-test")
			qt.Check(t, qt.IsNotNil(err))
		})
	}
}

func TestFileWriteSettingsAcceptTheLimits(t *testing.T) {
	for _, c := range []struct{ name, value string }{
		{"FILE_WRITES_MAX", "1"}, {"FILE_WRITES_MAX", "256"},
		{"FILE_WRITE_MIN_RATE", "1"}, {"FILE_WRITE_MIN_RATE", "10485760"},
		{"FILE_WRITES_PER_PERSON", "1"}, {"FILE_WRITES_PER_PERSON", "64"},
	} {
		t.Setenv(c.name, c.value)
		app := api.TestApp(t)
		qt.Check(t, qt.IsNotNil(app.Config()))
	}
}
