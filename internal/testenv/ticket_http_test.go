package testenv

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTicketVerificationHTTPClientRouterRetainsHeaders(t *testing.T) {
	gotHeader := make(chan string, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader <- r.Header.Get("X-Route")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	router := NewTicketVerificationHTTPClientRouter(target, "route.example:80")
	client, err := router.Route(&http.Client{Transport: &http.Transport{}}, http.Header{"X-Route": {"proxy-a"}})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get("http://route.example/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := <-gotHeader; got != "proxy-a" {
		t.Errorf("routed request header = %q, want proxy-a", got)
	}
	if got := router.DialedAddresses(); len(got) != 1 || got[0] != "route.example:80" {
		t.Errorf("dialed addresses = %v, want [route.example:80]", got)
	}
}
