package documentstore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gmb-lib/go-authbyte/authclient"
	"github.com/gmb-lib/go-platform-kit/broker"
	"github.com/gmb-lib/go-platform-kit/propagation"
)

// posterTo is a poster whose token and records go to server.
func posterTo(t *testing.T, server string) *accessAuditPoster {
	t.Helper()
	ac, err := authclient.New(&authclient.Configuration{
		IssuerURL:           server,
		ServiceAudience:     "svc:document",
		ServiceClientID:     "svc:test",
		ServiceClientSecret: "test-only",
		JWKSCacheTTL:        time.Minute,
		DPoPReplayBackend:   authclient.ReplayBackendMemory,
	})
	if err != nil {
		t.Fatalf("authclient: %v", err)
	}

	return newAccessAuditPoster(ac, server, "svc:access-audit", "access-audit:write")
}

func TestAccessRecordGoesWithItsCorrelationIDAndTimeLimit(t *testing.T) {
	ids := make(chan string, 1)
	release := make(chan struct{})
	hang := false
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"t","expires_in":300}`))
	})
	mux.HandleFunc("/v1/access-records", func(_ http.ResponseWriter, r *http.Request) {
		if hang {
			<-release

			return
		}
		ids <- r.Header.Get(propagation.HeaderCorrelationID)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	defer close(release)
	poster := posterTo(t, server.URL)

	ctx := propagation.WithCorrelationID(context.Background(), "corr-123")
	if err := poster.Post(ctx, &broker.Envelope{}); err != nil {
		t.Fatalf("Post: %v", err)
	}
	if got := <-ids; got != "corr-123" {
		t.Fatalf("correlation id on the wire = %q", got)
	}

	// A service that takes the record and never answers is not waited for past
	// the context's deadline.
	hang = true
	bounded, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := poster.Post(bounded, &broker.Envelope{})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(started) > 5*time.Second {
		t.Fatalf("Post = %v after %s, want the deadline", err, time.Since(started))
	}
}
