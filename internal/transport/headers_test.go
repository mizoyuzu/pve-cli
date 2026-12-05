package transport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/ciroiriarte/pve-cli/internal/auth"
)

func TestCustomHeadersOnGetAndPost(t *testing.T) {
	type observedRequest struct {
		method        string
		headerNames   []string
		customHeader  string
		authorization string
	}
	gotRequests := make(chan observedRequest, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observed := observedRequest{
			method:        r.Method,
			customHeader:  r.Header.Get("X-Mixed-Case"),
			authorization: r.Header.Get("Authorization"),
		}
		for name := range r.Header {
			observed.headerNames = append(observed.headerNames, name)
		}
		gotRequests <- observed
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":null}`))
	}))
	defer srv.Close()

	token, err := auth.NewToken("u@pam!c", "secret")
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(Options{
		BaseURL: srv.URL,
		Auth:    token,
		Headers: http.Header{"x-mIXed-cAse": {"custom-value"}, "Authorization": {"custom-auth"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.DoRaw(context.Background(), &Request{Method: http.MethodGet, Path: "/headers"}); err != nil {
		t.Fatalf("GET: %v", err)
	}
	if _, err := client.DoRaw(context.Background(), &Request{Method: http.MethodPost, Path: "/headers", Form: url.Values{"a": {"b"}}}); err != nil {
		t.Fatalf("POST: %v", err)
	}
	for i, wantMethod := range []string{http.MethodGet, http.MethodPost} {
		got := <-gotRequests
		if got.method != wantMethod {
			t.Errorf("request %d method = %q, want %q", i+1, got.method, wantMethod)
		}
		if got.customHeader != "custom-value" {
			t.Errorf("%s custom header = %q", got.method, got.customHeader)
		}
		if got.authorization != "PVEAPIToken=u@pam!c=secret" {
			t.Errorf("%s Authorization = %q; custom headers must not override auth", got.method, got.authorization)
		}
		canonical := false
		for _, name := range got.headerNames {
			if name == "X-Mixed-Case" {
				canonical = true
				break
			}
		}
		if !canonical {
			t.Errorf("custom header name was not canonicalized; received names %v", got.headerNames)
		}
	}
}

func TestClientPreservesBasePathAndCustomHeader(t *testing.T) {
	type observedRequest struct {
		path   string
		header string
	}
	gotRequest := make(chan observedRequest, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequest <- observedRequest{path: r.URL.Path, header: r.Header.Get("X-Proxy-Route")}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":null}`))
	}))
	defer srv.Close()

	client, err := New(Options{
		BaseURL: srv.URL + "/team-a",
		Headers: http.Header{"X-Proxy-Route": {"gateway"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.DoRaw(context.Background(), &Request{Method: http.MethodGet, Path: "/version"}); err != nil {
		t.Fatalf("GET: %v", err)
	}
	got := <-gotRequest
	if got.path != "/team-a/api2/json/version" {
		t.Errorf("request path = %q, want /team-a/api2/json/version", got.path)
	}
	if got.header != "gateway" {
		t.Errorf("custom header = %q, want gateway", got.header)
	}
}

func TestClientPreservesEscapedBasePath(t *testing.T) {
	type observedRequest struct {
		requestURI string
		path       string
	}
	gotRequest := make(chan observedRequest, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequest <- observedRequest{requestURI: r.RequestURI, path: r.URL.Path}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":null}`))
	}))
	defer srv.Close()

	client, err := New(Options{BaseURL: srv.URL + "/team%2Fa"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.DoRaw(context.Background(), &Request{Method: http.MethodGet, Path: "/version"}); err != nil {
		t.Fatalf("GET: %v", err)
	}
	got := <-gotRequest
	if got.requestURI != "/team%2Fa/api2/json/version" {
		t.Errorf("RequestURI = %q, want /team%%2Fa/api2/json/version", got.requestURI)
	}
	if got.path != "/team/a/api2/json/version" {
		t.Errorf("decoded path = %q, want /team/a/api2/json/version", got.path)
	}
}

func TestNewHTTPClientCarriesCustomHeaders(t *testing.T) {
	gotHeader := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader <- r.Header.Get("X-Login-Proxy")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	client, err := NewHTTPClient(TLSConfig{}, 0, http.Header{"X-Login-Proxy": {"required"}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := <-gotHeader; got != "required" {
		t.Errorf("ticket-login HTTP client header = %q, want required", got)
	}
}
