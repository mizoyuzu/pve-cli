package auth

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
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

// TicketRejector records that one exact cached ticket was rejected. A separate
// marker keeps rejection from overwriting a replacement in the ticket slot.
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
	return k.load(keyring.Get)
}

func (k *KeyringTicketCache) load(get func(string, string) (string, error)) (CachedTicket, bool) {
	c, ok := k.read(get)
	if !ok {
		return c, false
	}
	if c.Ticket == "" {
		return c, true
	}
	_, err := get(ticketRejectionService, k.rejectionAccount(c.Ticket))
	if errors.Is(err, keyring.ErrNotFound) {
		return c, true
	}
	if err != nil {
		return CachedTicket{}, false
	}

	// A confirmed rejection marker may race a replacement written into the
	// shared slot. Re-read once, then validate that ticket's own marker before
	// returning it. Normal cache loads need only one slot read.
	replacement, ok := k.read(get)
	if !ok {
		return CachedTicket{}, false
	}
	if replacement.Ticket == "" {
		return replacement, true
	}
	_, err = get(ticketRejectionService, k.rejectionAccount(replacement.Ticket))
	if errors.Is(err, keyring.ErrNotFound) {
		return replacement, true
	}
	return CachedTicket{}, false
}

func (k *KeyringTicketCache) read(get func(string, string) (string, error)) (CachedTicket, bool) {
	var c CachedTicket
	v, err := get(k.Service, k.Key)
	if err != nil || v == "" || json.Unmarshal([]byte(v), &c) != nil {
		return CachedTicket{}, false
	}
	return c, true
}

// Save writes the ticket; errors are ignored (best-effort cache).
func (k *KeyringTicketCache) Save(c CachedTicket) {
	b, err := json.Marshal(c)
	if err != nil {
		return
	}
	previous, hadPrevious := k.read(keyring.Get)
	if err := keyring.Set(k.Service, k.Key, string(b)); err != nil {
		return
	}
	if hadPrevious && previous.Ticket != "" && previous.Ticket != c.Ticket {
		k.clearRejection(previous.Ticket)
	}
	if c.Ticket != "" {
		k.clearRejection(c.Ticket)
	}
}

// Delete removes the cached ticket; errors (e.g. no entry) are ignored.
func (k *KeyringTicketCache) Delete() {
	k.delete(keyring.Get, keyring.Delete)
}

func (k *KeyringTicketCache) delete(
	get func(string, string) (string, error),
	delete func(string, string) error,
) {
	previous, hadPrevious := k.read(get)
	err := delete(k.Service, k.Key)
	if err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return
	}
	if hadPrevious && previous.Ticket != "" {
		_ = delete(ticketRejectionService, k.rejectionAccount(previous.Ticket))
	}
}

// Reject adds a persistent marker for exactly ticket under this cache key.
// Neither the marker account nor its service contains the bearer ticket. The
// slot is checked both before and after publishing the marker so a concurrent
// replacement is never overwritten or retired. Keyring backends expose no
// compare-and-swap operation, so writing the rejection into the slot itself
// would risk replacing a newer ticket between Get and Set.
func (k *KeyringTicketCache) Reject(ticket string) {
	k.reject(ticket, keyring.Get, keyring.Set, keyring.Delete)
}

func (k *KeyringTicketCache) reject(
	ticket string,
	get func(string, string) (string, error),
	set func(string, string, string) error,
	delete func(string, string) error,
) {
	if k == nil || ticket == "" {
		return
	}
	cached, ok := k.read(get)
	if !ok || cached.Ticket != ticket {
		return
	}
	account := k.rejectionAccount(ticket)
	if err := set(ticketRejectionService, account, "rejected"); err != nil {
		return
	}
	value, err := get(k.Service, k.Key)
	if errors.Is(err, keyring.ErrNotFound) || (err == nil && value == "") {
		_ = delete(ticketRejectionService, account)
		return
	}
	if err != nil {
		// A transient read failure cannot prove that the slot changed. Keep the
		// exact-ticket marker; it cannot reject a different replacement ticket.
		return
	}
	var current CachedTicket
	if json.Unmarshal([]byte(value), &current) != nil {
		return
	}
	if current.Ticket != ticket {
		_ = delete(ticketRejectionService, account)
	}
}

func (k *KeyringTicketCache) clearRejection(ticket string) {
	if ticket != "" {
		_ = keyring.Delete(ticketRejectionService, k.rejectionAccount(ticket))
	}
}

func (k *KeyringTicketCache) rejectionAccount(ticket string) string {
	return rejectionAccountFor(k.Service, k.Key, ticket, runtime.GOOS == "windows")
}

func rejectionAccountFor(service, key, ticket string, caseInsensitiveSlot bool) string {
	if caseInsensitiveSlot {
		service = strings.ToLower(service)
		key = strings.ToLower(key)
	}
	h := sha256.New()
	writeField := func(value string) {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(value))
	}
	writeField(service)
	writeField(key)
	writeField(ticket)
	return "ticket-rejected:v1:" + hex.EncodeToString(h.Sum(nil))
}
