package transport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNewRejectsQueryAndFragmentBaseURLs(t *testing.T) {
	cases := []struct {
		name   string
		suffix string
		secret string
	}{
		{name: "query", suffix: "?route=query-secret", secret: "query-secret"},
		{name: "malformed query", suffix: "?route=query-secret%zz", secret: "query-secret"},
		{name: "empty query", suffix: "?"},
		{name: "fragment", suffix: "#route=fragment-secret", secret: "fragment-secret"},
		{name: "empty fragment", suffix: "#"},
		{name: "escaped fragment", suffix: "#route=fragment%2Fsecret", secret: "fragment%2Fsecret"},
	}
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(`{"data":null}`))
	}))
	defer srv.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := New(Options{BaseURL: srv.URL + tc.suffix})
			if err == nil {
				_, err = client.DoRaw(context.Background(), &Request{Method: http.MethodGet, Path: "/version"})
			}
			const wantErr = "transport: BaseURL must not include a query or fragment"
			if err == nil || err.Error() != wantErr {
				t.Fatalf("New error = %v, want %q", err, wantErr)
			}
			if tc.secret != "" && strings.Contains(err.Error(), tc.secret) {
				t.Errorf("error exposed URL component %q: %v", tc.secret, err)
			}
			if got := requests.Load(); got != 0 {
				t.Errorf("server received %d request(s) before rejection", got)
			}
		})
	}
}
