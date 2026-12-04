package auth

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/zalando/go-keyring"
)

// TicketCache persists a TFA-confirmed ticket between runs, so a two-factor
// user is not asked for a code on every command. Implementations are
// best-effort: a failed Save just means the next run logs in again.
type TicketCache interface {
	Load() (CachedTicket, bool)
	Save(CachedTicket)
	Delete()
}

// TicketRejector records that one exact cached ticket was rejected. The marker
// is independent of the cache value, so retiring an old ticket cannot erase a
// replacement published concurrently.
type TicketRejector interface {
	Reject(ticket string)
}

// CachedTicket is a persisted ticket. Ticket is the raw ticket string (used as
// the password to renew it); Cookies are what the server set on login.
type CachedTicket struct {
	User    string         `json:"user"`
	Ticket  string         `json:"ticket"`
	CSRF    string         `json:"csrf"`
	Cookies []CachedCookie `json:"cookies,omitempty"`
	Issued  time.Time      `json:"issued"`
}

// CachedCookie is one persisted auth cookie.
type CachedCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (c CachedTicket) cookieList(name string) []*http.Cookie {
	out := make([]*http.Cookie, 0, len(c.Cookies))
	for _, ck := range c.Cookies {
		out = append(out, &http.Cookie{Name: ck.Name, Value: ck.Value})
	}
	if len(out) == 0 && c.Ticket != "" {
		if name == "" {
			name = "PVEAuthCookie"
		}
		out = append(out, &http.Cookie{Name: name, Value: c.Ticket})
	}
	return out
}

// KeyringTicketCache stores the ticket in the OS keyring, keyed by provider,
// user and server so a ticket is never replayed to another backend, server or
// user.
// With no keyring available nothing is cached (the ticket is a bearer
// credential, so it is never written to the config file).
type KeyringTicketCache struct {
	Service string
	Key     string
}

const ticketRejectionService = "pve-cli-ticket-rejections-v1"

// NewKeyringTicketCache returns the cache entry for user@server on provider
// ("" means pve) under service. Header-routed tickets use a versioned digest
// because keyring account names may be case-insensitive and the source fields
// can contain delimiters. Headerless tickets retain their legacy key format.
func NewKeyringTicketCache(service, provider, server, user string, route ...string) *KeyringTicketCache {
	if provider == "" {
		provider = "pve"
	}
	key := "ticket:" + provider + ":" + user + "@" + strings.TrimRight(server, "/")
	if len(route) > 0 && route[0] != "" {
		h := sha256.New()
		writeField := func(value string) {
			var size [8]byte
			binary.BigEndian.PutUint64(size[:], uint64(len(value)))
			_, _ = h.Write(size[:])
			_, _ = h.Write([]byte(value))
		}
		digestProvider := strings.ToLower(strings.TrimSpace(provider))
		if digestProvider == "" {
			digestProvider = "pve"
		}
		writeField(digestProvider)
		writeField(user)
		endpoint := strings.TrimRight(server, "/")
		if canonical, ok := config.NormalizeEndpoint(digestProvider, server); ok {
			endpoint = canonical
		}
		// Config resolution owns endpoint identity: default ports, host/scheme
		// case, and escaped-path normalization match header binding. Its path
		// normalization deliberately preserves path case and encoded separators.
		writeField(endpoint)
		writeField(route[0])
		key = "ticket-headers:v3:" + hex.EncodeToString(h.Sum(nil))
	}
	return &KeyringTicketCache{Service: service, Key: key}
}

// Load reads the cached ticket, if any.
func (k *KeyringTicketCache) Load() (CachedTicket, bool) {
	var c CachedTicket
	v, err := keyring.Get(k.Service, k.Key)
	if err != nil || v == "" {
		return c, false
	}
	if json.Unmarshal([]byte(v), &c) != nil {
		return c, false
	}
	if c.Ticket != "" {
		_, err := keyring.Get(ticketRejectionService, k.rejectionAccount(c.Ticket))
		if err == nil || !errors.Is(err, keyring.ErrNotFound) {
			return CachedTicket{}, false
		}
	}
	return c, true
}

// Save writes the ticket; errors are ignored (best-effort cache).
func (k *KeyringTicketCache) Save(c CachedTicket) {
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	_ = keyring.Set(k.Service, k.Key, string(b))
}

// Delete removes the cached ticket; errors (e.g. no entry) are ignored.
func (k *KeyringTicketCache) Delete() {
	_ = keyring.Delete(k.Service, k.Key)
}

// Reject adds a persistent marker for exactly ticket under this cache key.
// Neither the marker account nor its service contains the bearer ticket.
func (k *KeyringTicketCache) Reject(ticket string) {
	if k == nil || ticket == "" {
		return
	}
	_ = keyring.Set(ticketRejectionService, k.rejectionAccount(ticket), "rejected")
}

func (k *KeyringTicketCache) rejectionAccount(ticket string) string {
	h := sha256.New()
	writeField := func(value string) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	writeField(k.Service)
	writeField(k.Key)
	writeField(ticket)
	return "ticket-rejected:v1:" + hex.EncodeToString(h.Sum(nil))
}
