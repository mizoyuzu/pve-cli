package transport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gorilla/websocket"

	"github.com/ciroiriarte/pve-cli/internal/auth"
)

func TestDialWebsocketAuthAndUpgrade(t *testing.T) {
	type requestHeaders struct {
		authorization string
		custom        string
	}
	gotHeaders := make(chan requestHeaders, 1)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders <- requestHeaders{
			authorization: r.Header.Get("Authorization"),
			custom:        r.Header.Get("X-Console-Route"),
		}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		// echo the first text frame back
		if _, msg, err := c.ReadMessage(); err == nil {
			_ = c.WriteMessage(websocket.TextMessage, msg)
		}
	}))
	defer srv.Close()

	tok, _ := auth.NewToken("root@pam!cli", "secret")
	cl, err := New(Options{BaseURL: srv.URL, Auth: tok, Headers: http.Header{"x-console-route": {"proxy-a"}}})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := cl.DialWebsocket(context.Background(), "/nodes/n/qemu/100/vncwebsocket",
		url.Values{"port": {"5900"}, "vncticket": {"PVEVNC:abc"}})
	if err != nil {
		t.Fatalf("DialWebsocket: %v", err)
	}
	defer conn.Close()

	got := <-gotHeaders
	if got.authorization != "PVEAPIToken=root@pam!cli=secret" {
		t.Errorf("upgrade request missing token auth header; got %q", got.authorization)
	}
	if got.custom != "proxy-a" {
		t.Errorf("upgrade request custom header = %q, want proxy-a", got.custom)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := conn.ReadMessage(); err != nil || string(msg) != "ping" {
		t.Errorf("echo failed: msg=%q err=%v", msg, err)
	}
}

func TestDialWebsocketPreservesBasePath(t *testing.T) {
	gotPath := make(chan string, 1)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath <- r.URL.Path
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		_ = c.Close()
	}))
	defer srv.Close()

	cl, err := New(Options{BaseURL: srv.URL + "/team-a"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := cl.DialWebsocket(context.Background(), "/nodes/n/qemu/100/vncwebsocket", url.Values{})
	if err != nil {
		t.Fatalf("DialWebsocket: %v", err)
	}
	_ = conn.Close()
	if got := <-gotPath; got != "/team-a/api2/json/nodes/n/qemu/100/vncwebsocket" {
		t.Errorf("websocket path = %q, want /team-a/api2/json/nodes/n/qemu/100/vncwebsocket", got)
	}
}

func TestDialWebsocketPreservesEscapedBasePath(t *testing.T) {
	type observedRequest struct {
		requestURI string
		path       string
	}
	gotRequest := make(chan observedRequest, 1)
	up := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRequest <- observedRequest{requestURI: r.RequestURI, path: r.URL.Path}
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		_ = c.Close()
	}))
	defer srv.Close()

	cl, err := New(Options{BaseURL: srv.URL + "/team%2Fa"})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := cl.DialWebsocket(context.Background(), "/nodes/n/qemu/100/vncwebsocket", url.Values{})
	if err != nil {
		t.Fatalf("DialWebsocket: %v", err)
	}
	_ = conn.Close()

	got := <-gotRequest
	const wantURI = "/team%2Fa/api2/json/nodes/n/qemu/100/vncwebsocket"
	if got.requestURI != wantURI {
		t.Errorf("RequestURI = %q, want %s", got.requestURI, wantURI)
	}
	if got.path != "/team/a/api2/json/nodes/n/qemu/100/vncwebsocket" {
		t.Errorf("decoded path = %q, want /team/a/api2/json/nodes/n/qemu/100/vncwebsocket", got.path)
	}
}
