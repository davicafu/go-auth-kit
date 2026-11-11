package goauth

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Audit event types.
const (
	EventRegister          = "register"
	EventLoginSuccess      = "login.success"
	EventLoginFailure      = "login.failure"
	EventLogout            = "logout"
	EventTokenRefresh      = "token.refresh"
	EventAuthzDenied       = "authz.denied"
	EventRateLimitExceeded = "ratelimit.exceeded"
	EventTokenRevoke       = "token.revoke"
	EventResetRequested    = "password.reset.requested"
	EventResetCompleted    = "password.reset.completed"
	EventMagicLinkRequest  = "magic_link.requested"
	EventOAuthLink         = "oauth.link"
	EventPasskeyRegister   = "passkey.register"
	EventPasskeyDelete     = "passkey.delete"
)

// Audit event outcomes.
const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"
)

// AuditEvent is a security-relevant event. It never carries passwords,
// tokens or session IDs.
type AuditEvent struct {
	Time      time.Time
	Type      string // one of the Event constants
	Outcome   string // one of the Outcome constants
	UserID    string // empty when unknown
	IP        string // client IP, resolved through Config.TrustedProxies
	UserAgent string
	RequestID string
	Metadata  map[string]string
}

// AuditSink receives audit events. Record must not block for long and is
// called on the request path; it returns no error because a failure to
// audit never fails an authentication request, so a sink reports its own
// failures. Implementations must be safe for concurrent use.
type AuditSink interface {
	Record(ctx context.Context, e AuditEvent)
}

type slogAuditSink struct{ logger *slog.Logger }

// NewSlogAuditSink returns an AuditSink that writes each event as one Info
// record with the message "goauth.audit", at the event's time. It is the
// default, on Config.Logger, when Config.Audit is nil. A nil logger means
// slog.Default().
func NewSlogAuditSink(logger *slog.Logger) AuditSink {
	if logger == nil {
		logger = slog.Default()
	}
	return slogAuditSink{logger: logger}
}

func (s slogAuditSink) Record(ctx context.Context, e AuditEvent) {
	h := s.logger.Handler()
	if !h.Enabled(ctx, slog.LevelInfo) {
		return
	}
	r := slog.NewRecord(e.Time, slog.LevelInfo, "goauth.audit", 0)
	r.AddAttrs(
		slog.String("event", e.Type),
		slog.String("outcome", e.Outcome),
		slog.String("user_id", e.UserID),
		slog.String("ip", e.IP),
		slog.String("user_agent", e.UserAgent),
		slog.String("request_id", e.RequestID),
	)
	if len(e.Metadata) > 0 {
		attrs := make([]any, 0, len(e.Metadata))
		for _, k := range slices.Sorted(maps.Keys(e.Metadata)) {
			attrs = append(attrs, slog.String(k, e.Metadata[k]))
		}
		r.AddAttrs(slog.Group("metadata", attrs...))
	}
	// A handler error has nowhere better to go than the handler itself.
	_ = h.Handle(ctx, r)
}

const maxRequestIDSize = 128

// headerRequestID reads X-Request-ID. It comes from the client, so only
// printable ASCII is kept, up to maxRequestIDSize bytes.
func headerRequestID(r *http.Request) string {
	var b strings.Builder
	for _, c := range []byte(r.Header.Get("X-Request-ID")) {
		if b.Len() == maxRequestIDSize {
			break
		}
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// audit records an event about r. meta is alternating keys and values.
func (a *Auth) audit(r *http.Request, typ, outcome, userID string, meta ...string) {
	a.auditer(r)(r.Context(), typ, outcome, userID, meta...)
}

// auditFunc records an event with the request details captured earlier.
type auditFunc func(ctx context.Context, typ, outcome, userID string, meta ...string)

// auditer captures r's client details, so events can be recorded after
// the handler has returned (by background work).
func (a *Auth) auditer(r *http.Request) auditFunc {
	ua, ip := a.clientMetadata(r)
	reqID := a.requestID(r)
	return func(ctx context.Context, typ, outcome, userID string, meta ...string) {
		a.record(ctx, AuditEvent{Type: typ, Outcome: outcome, UserID: userID, IP: ip, UserAgent: ua, RequestID: reqID}, meta)
	}
}

func (a *Auth) record(ctx context.Context, e AuditEvent, meta []string) {
	e.Time = a.now()
	if len(meta) > 0 {
		e.Metadata = make(map[string]string, len(meta)/2)
		for i := 0; i+1 < len(meta); i += 2 {
			e.Metadata[meta[i]] = meta[i+1]
		}
	}
	a.auditSink.Record(ctx, e)
}
