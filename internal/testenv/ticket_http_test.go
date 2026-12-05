package testenv

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTicketVerificationHTTPClientRouterRoutesToTarget(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	router := NewTicketVerificationHTTPClientRouter(target, "route.example:80")
	client, err := router.Route(&http.Client{Transport: &http.Transport{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get("http://route.example/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := router.DialedAddresses(); len(got) != 1 || got[0] != "route.example:80" {
		t.Errorf("dialed addresses = %v, want [route.example:80]", got)
	}
}
