package testenv

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"
)

// TicketVerificationHTTPClientRouter routes an HTTPS client's transport to an
// httptest server while retaining custom headers. The factory below builds the
// real TLS-configured transport so integration tests don't replace it in CLI.
type TicketVerificationHTTPClientRouter struct {
	target      *httptest.Server
	wantAddress string
	mu          sync.Mutex
	dialed      []string
}

func NewTicketVerificationHTTPClientRouter(target *httptest.Server, wantAddress string) *TicketVerificationHTTPClientRouter {
	return &TicketVerificationHTTPClientRouter{target: target, wantAddress: wantAddress}
}

// TicketVerificationHTTPClientFactory builds the real TLS-configured client
// used by provider verification, then routes its transport to an httptest
// server without changing TLS or custom-header behavior in CLI tests.
func TicketVerificationHTTPClientFactory[T any](
	router *TicketVerificationHTTPClientRouter,
	newClient func(T, time.Duration, ...http.Header) (*http.Client, error),
	applyHeaders func(*http.Client, http.Header) *http.Client,
) func(T, time.Duration, ...http.Header) (*http.Client, error) {
	return func(tlsConfig T, timeout time.Duration, headers ...http.Header) (*http.Client, error) {
		client, err := newClient(tlsConfig, timeout)
		if err != nil {
			return nil, err
		}
		return router.Route(client, applyHeaders, headers...)
	}
}

func (r *TicketVerificationHTTPClientRouter) Route(
	client *http.Client,
	applyHeaders func(*http.Client, http.Header) *http.Client,
	headers ...http.Header,
) (*http.Client, error) {
	base, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("ticket verification test transport has unexpected type %T", client.Transport)
	}
	routed := base.Clone()
	routed.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		r.mu.Lock()
		r.dialed = append(r.dialed, address)
		r.mu.Unlock()
		if r.wantAddress != "" && address != r.wantAddress {
			return nil, fmt.Errorf("ticket verification dial target = %q, want %s", address, r.wantAddress)
		}
		return (&net.Dialer{}).DialContext(ctx, network, r.target.Listener.Addr().String())
	}
	clientCopy := *client
	clientCopy.Transport = routed
	if len(headers) > 0 {
		if applyHeaders == nil {
			return nil, fmt.Errorf("ticket verification test header wrapper is unavailable")
		}
		return applyHeaders(&clientCopy, headers[0]), nil
	}
	return &clientCopy, nil
}

func (r *TicketVerificationHTTPClientRouter) DialedAddresses() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.dialed...)
}
