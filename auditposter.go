package documentstore

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/gmb-lib/go-authbyte/authclient"
	"github.com/gmb-lib/go-platform-kit/broker"
)

// accessAuditPoster implements gdpr.Poster: it delivers one access record to the
// access-audit service authenticated as this service with a DPoP-bound service
// token (go-authbyte). The gdpr client gives Post a plain context, for a record
// of a request as for one out of the outbox: its deadline bounds the call, and the
// correlation id it carries, when it does, goes out with it. (Mirrors
// eparaksts-signer/auditposter.go.)
type accessAuditPoster struct {
	auth     *authclient.Client
	url      string
	audience string
	scope    string
}

// newAccessAuditPoster builds a Poster targeting baseURL's /v1/access-records.
func newAccessAuditPoster(ac *authclient.Client, baseURL, audience, scope string) *accessAuditPoster {
	return &accessAuditPoster{
		auth:     ac,
		url:      strings.TrimSuffix(baseURL, "/") + "/v1/access-records",
		audience: audience,
		scope:    scope,
	}
}

// Post delivers rec. A non-nil error means the record was NOT persisted (the gdpr
// client then buffers a routine record or fails a privileged one).
func (p *accessAuditPoster) Post(ctx context.Context, rec *broker.Envelope) error {
	body, err := json.Marshal(rec)
	if err != nil {
		return err
	}

	resp, err := p.auth.DoService(ctx, p.audience, p.scope, http.MethodPost, p.url, nil, body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("access-audit: POST %s returned %d", p.url, resp.StatusCode)
	}

	return nil
}
