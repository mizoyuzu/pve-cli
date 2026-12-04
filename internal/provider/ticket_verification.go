package provider

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ciroiriarte/pve-cli/internal/auth"
	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/ciroiriarte/pve-cli/internal/transport"
)

// TicketVerificationOptions contains transport-neutral settings for the
// credential check performed by `auth login`.
type TicketVerificationOptions struct {
	Provider    string
	Server      string
	User        string
	Password    string
	OTP         string
	Fingerprint string
	Insecure    bool
	Headers     config.Headers
	PromptOTP   func() (string, error)
}

// TicketVerificationResult reports the successful verification and any TFA
// ticket staged in memory for publication before the profile commit.
type TicketVerificationResult struct {
	Verified     bool
	TFA          bool
	StagedTicket *auth.CachedTicket
}

// ticketVerificationClientFactory is replaceable through
// SetTicketVerificationHTTPClientFactoryForTest so CLI integration tests can
// route portless endpoints to httptest without moving raw HTTP construction
// into the CLI layer.
var ticketVerificationClientFactory = transport.NewHTTPClient

// SetTicketVerificationHTTPClientFactoryForTest replaces the HTTP client
// factory used by VerifyTicketLogin and returns a restore function. It is a
// test seam; production callers should pass transport-neutral options instead.
func SetTicketVerificationHTTPClientFactoryForTest(
	factory func(transport.TLSConfig, time.Duration, ...http.Header) (*http.Client, error),
) func() {
	previous := ticketVerificationClientFactory
	if factory != nil {
		ticketVerificationClientFactory = factory
	}
	return func() { ticketVerificationClientFactory = previous }
}

// VerifyTicketLogin verifies ticket credentials without exposing the raw HTTP
// client or header conversion to the CLI. TFA-confirmed tickets are staged in
// memory; callers publish them after verification and before committing the
// profile so a failed config save does not discard the verified session.
func VerifyTicketLogin(ctx context.Context, options TicketVerificationOptions) (TicketVerificationResult, error) {
	var result TicketVerificationResult
	client, err := ticketVerificationClientFactory(
		transport.TLSConfig{Fingerprint: options.Fingerprint, Insecure: options.Insecure},
		0,
		config.HeaderFromMap(options.Headers),
	)
	if err != nil {
		return result, err
	}
	ticket, err := auth.NewProviderTicket(
		options.Provider,
		KeyringService,
		options.Server,
		options.User,
		options.Password,
		client,
		config.HeadersFingerprint(options.Headers),
	)
	if err != nil {
		return result, err
	}
	ticket.OTP = options.OTP
	ticket.PromptOTP = options.PromptOTP
	cache := &stagedTicketCache{}
	ticket.Cache = cache
	if err := ticket.Refresh(ctx); err != nil {
		if errors.Is(err, transport.ErrRedirectRefused) || errors.Is(err, auth.ErrTicketRedirectRefused) {
			return result, transport.ErrRedirectRefused
		}
		return result, err
	}
	result.Verified = true
	result.TFA = ticket.TFA()
	if cache.ticket != nil {
		staged := *cache.ticket
		staged.Cookies = append([]auth.CachedCookie(nil), cache.ticket.Cookies...)
		result.StagedTicket = &staged
	}
	return result, nil
}

type stagedTicketCache struct {
	ticket *auth.CachedTicket
}

func (*stagedTicketCache) Load() (auth.CachedTicket, bool) { return auth.CachedTicket{}, false }

func (c *stagedTicketCache) Save(ticket auth.CachedTicket) {
	copy := ticket
	copy.Cookies = append([]auth.CachedCookie(nil), ticket.Cookies...)
	c.ticket = &copy
}

func (c *stagedTicketCache) Delete() { c.ticket = nil }
