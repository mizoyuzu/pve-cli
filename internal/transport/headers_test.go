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
	var methods []string
	var gotHeaderNames []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method)
		if got := r.Header.Get("X-Mixed-Case"); got != "custom-value" {
			t.Errorf("%s custom header = %q", r.Method, got)
		}
		if got := r.Header.Get("Authorization"); got != "PVEAPIToken=u@pam!c=secret" {
			t.Errorf("%s Authorization = %q; custom headers must not override auth", r.Method, got)
		}
		for name := range r.Header {
			gotHeaderNames = append(gotHeaderNames, name)
		}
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
	if len(methods) != 2 || methods[0] != http.MethodGet || methods[1] != http.MethodPost {
		t.Errorf("methods = %v, want GET and POST", methods)
	}
	for _, name := range gotHeaderNames {
		if name == "X-Mixed-Case" {
			return
		}
	}
	t.Errorf("custom header name was not canonicalized; received names %v", gotHeaderNames)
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
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Login-Proxy")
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
	if got != "required" {
		t.Errorf("ticket-login HTTP client header = %q, want required", got)
	}
}
