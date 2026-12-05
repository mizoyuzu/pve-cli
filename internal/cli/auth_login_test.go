package cli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"
)

func generatedLoginAccountFromRef(t *testing.T, ref, profile, wantGeneration string) string {
	t.Helper()
	service, account, ok := parseKeyringRef(ref)
	if !ok || service != keyringCredentialService {
		t.Fatalf("secret_ref = %q, want generated credential service", ref)
	}
	generation, ok := loginCredentialAccountGeneration(profile, account)
	if !ok || generation != wantGeneration {
		t.Fatalf("secret_ref account = %q, want profile %q generation %q", account, profile, wantGeneration)
	}
	_, nonce, hasNonce := strings.Cut(strings.TrimPrefix(account, profile+":"), ":")
	if !hasNonce || !isLoginCredentialNonce(nonce) {
		t.Fatalf("generated account %q has no 128-bit nonce suffix", account)
	}
	return account
}

type synchronizedLoginCredentialStore struct {
	mu     sync.Mutex
	values map[string]string
}

func newSynchronizedLoginCredentialStore() *synchronizedLoginCredentialStore {
	return &synchronizedLoginCredentialStore{values: make(map[string]string)}
}

func (s *synchronizedLoginCredentialStore) Get(service, account string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.values[service+"\x00"+account]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}

func (s *synchronizedLoginCredentialStore) Set(service, account, value string) error {
	s.mu.Lock()
	s.values[service+"\x00"+account] = value
	s.mu.Unlock()
	return nil
}

func (s *synchronizedLoginCredentialStore) Delete(service, account string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := service + "\x00" + account
	if _, ok := s.values[key]; !ok {
		return keyring.ErrNotFound
	}
	delete(s.values, key)
	return nil
}

// #8: `pc auth login --user` writes a ticket-auth profile. A pinned fingerprint
// keeps login offline (no TOFU probe); --password avoids the interactive prompt.
func TestAuthLoginTicketWritesTicketProfile(t *testing.T) {
	keyring.MockInit() // never touch the developer's real keyring
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", cfg)

	fp := "sha256:" + strings.Repeat("ab", 32)
	_, err := runCLI(t, "auth", "login", "https://pve.example:8006",
		"--user", "root@pam", "--password", "pw", "--fingerprint", fp, "--profile", "p1")
	if err != nil {
		t.Fatalf("auth login --user: %v", err)
	}

	f, err := config.Load(cfg)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	prof, ok := f.Profiles["p1"]
	if !ok {
		t.Fatal("profile p1 not written")
	}
	if prof.Auth.Type != "ticket" {
		t.Errorf("auth type = %q, want ticket", prof.Auth.Type)
	}
	if prof.Auth.User != "root@pam" {
		t.Errorf("user = %q, want root@pam", prof.Auth.User)
	}
	if prof.Auth.TokenID != "" {
		t.Errorf("ticket profile must not carry a token id, got %q", prof.Auth.TokenID)
	}
	if f.CurrentContext != "p1" {
		t.Errorf("current context = %q, want p1", f.CurrentContext)
	}
}

func TestSuccessfulLoginRetainsReplacedKeyringSecrets(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		oldRef               string
		shared               bool
		wantRetentionWarning bool
	}{
		{name: "unreferenced external keyring ref", oldRef: "keyring://legacy-service/old-account", wantRetentionWarning: true},
		{name: "keyring ref still shared", oldRef: "keyring://legacy-service/old-account", shared: true, wantRetentionWarning: true},
		{name: "non-keyring ref", oldRef: "env:PC_TEST_OLD_SECRET"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyring.MockInit()
			path := filepath.Join(t.TempDir(), "config.yaml")
			t.Setenv("PVE_CLI_CONFIG", path)
			t.Setenv("PVE_CLI_PROFILE", "")
			t.Setenv("PVE_CLI_CONTEXT", "")
			t.Setenv("PVE_CLI_SERVER", "")
			t.Setenv("PVE_CLI_HEADERS", "")
			if err := keyring.Set("legacy-service", "old-account", "old-secret"); err != nil {
				t.Fatal(err)
			}
			profiles := map[string]config.Profile{
				"lab": {Provider: "pve", Server: "https://old.example:8006", Auth: config.AuthConfig{Type: "token", SecretRef: tc.oldRef}},
			}
			if tc.shared {
				profiles["other"] = config.Profile{Auth: config.AuthConfig{SecretRef: tc.oldRef}}
			}
			if err := config.Save(path, &config.File{Profiles: profiles}); err != nil {
				t.Fatal(err)
			}

			previousDelete := deleteLoginCredential
			var deleted [][2]string
			deleteLoginCredential = func(service, account string) error {
				deleted = append(deleted, [2]string{service, account})
				return previousDelete(service, account)
			}
			t.Cleanup(func() { deleteLoginCredential = previousDelete })

			var loginErr error
			stderr := captureStderr(t, func() {
				_, loginErr = runCLI(t, "auth", "login", "https://pve.example:8006",
					"--token-id", "u@pam!new", "--token-secret", "new-secret", "--profile", "lab",
					"--fingerprint", "sha256:"+strings.Repeat("ab", 32))
			})
			if loginErr != nil {
				t.Fatalf("re-login: %v", loginErr)
			}
			if got := strings.Contains(stderr, "previous keyring credential retained"); got != tc.wantRetentionWarning {
				t.Errorf("retention warning = %t, want %t: %q", got, tc.wantRetentionWarning, stderr)
			}
			if len(deleted) != 0 {
				t.Errorf("keyring deletes = %v, want no deletes of previously configured refs", deleted)
			}
			_, oldErr := keyring.Get("legacy-service", "old-account")
			if oldErr != nil {
				t.Errorf("previous account was removed despite unknown external consumers: %v", oldErr)
			}
		})
	}
}

func TestAuthLoginNoKeyringPreservesEnvironmentReference(t *testing.T) {
	keyring.MockInitWithError(errors.New("keyring unavailable"))
	t.Cleanup(keyring.MockInit)
	path := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", path)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Setenv("PVE_CLI_SERVER", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	t.Setenv("PC_TEST_NO_KEYRING_SECRET", "token-secret-from-env")

	previousGet, previousSet, previousDelete := getLoginCredential, storeLoginCredential, deleteLoginCredential
	getCalls, setCalls, deleteCalls := 0, 0, 0
	getLoginCredential = func(string, string) (string, error) {
		getCalls++
		return "", errors.New("unexpected keyring get")
	}
	storeLoginCredential = func(string, string, string) error {
		setCalls++
		return errors.New("unexpected keyring set")
	}
	deleteLoginCredential = func(string, string) error {
		deleteCalls++
		return errors.New("unexpected keyring delete")
	}
	t.Cleanup(func() {
		getLoginCredential, storeLoginCredential, deleteLoginCredential = previousGet, previousSet, previousDelete
	})

	if _, err := runCLI(t, "auth", "login", "https://pve.example:8006",
		"--token-id", "svc@pve!cli", "--token-secret-ref", "env:PC_TEST_NO_KEYRING_SECRET",
		"--no-keyring", "--fingerprint", "sha256:AB", "--profile", "lab"); err != nil {
		t.Fatalf("keyring-free token login: %v", err)
	}
	if getCalls != 0 || setCalls != 0 || deleteCalls != 0 {
		t.Errorf("keyring calls = get:%d set:%d delete:%d, want zero", getCalls, setCalls, deleteCalls)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	got := f.Profiles["lab"].Auth
	if got.SecretRef != "env:PC_TEST_NO_KEYRING_SECRET" || got.Secret != "" {
		t.Errorf("saved auth = %+v, want only the supplied env secret reference", got)
	}
	if secret, err := config.ResolveSecretRef(got.SecretRef); err != nil || secret != "token-secret-from-env" {
		t.Errorf("saved env reference resolves to %q, %v", secret, err)
	}
}

func TestKeyringReferenceIdentityMatchesBackendCaseSemantics(t *testing.T) {
	if !sameLoginKeyringRefIdentity("PVE-CLI", "Lab:1:Nonce", "pve-cli", "lab:1:nonce", true) {
		t.Fatal("Windows keyring reference case variants should identify the same account")
	}
	if sameLoginKeyringRefIdentity("PVE-CLI", "Lab:1:Nonce", "pve-cli", "lab:1:nonce", false) {
		t.Fatal("case-sensitive keyring references should remain byte-exact")
	}
}

func TestAuthLoginTokenWritesTokenProfile(t *testing.T) {
	keyring.MockInit()
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", cfg)

	fp := "sha256:" + strings.Repeat("ab", 32)
	_, err := runCLI(t, "auth", "login", "https://pve.example:8006",
		"--token-id", "svc@pve!cli", "--token-secret", "s", "--fingerprint", fp)
	if err != nil {
		t.Fatalf("auth login --token-id: %v", err)
	}
	f, _ := config.Load(cfg)
	prof := f.Profiles["default"]
	if prof.Auth.Type != "token" || prof.Auth.TokenID != "svc@pve!cli" {
		t.Errorf("expected token profile, got %+v", prof.Auth)
	}
}

func TestAuthLoginRequiresExactlyOneMethod(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", cfg)

	_, err := runCLI(t, "auth", "login", "https://pve.example:8006")
	if err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("expected 'exactly one' error with no method, got %v", err)
	}
}

func TestAuthLoginRejectsRawQueryAndFragmentBeforeSideEffects(t *testing.T) {
	noTTY(t)
	originalProbe := probeServerCert
	originalStore := storeLoginCredential
	var probes atomic.Int32
	var credentialWrites atomic.Int32
	probeServerCert = func(string, time.Duration) (string, bool, error) {
		probes.Add(1)
		return "", false, nil
	}
	storeLoginCredential = func(service, account, secret string) error {
		if service == keyringCredentialService {
			credentialWrites.Add(1)
		}
		return originalStore(service, account, secret)
	}
	t.Cleanup(func() { probeServerCert = originalProbe })
	t.Cleanup(func() { storeLoginCredential = originalStore })

	for _, tc := range []struct {
		name   string
		server string
		ticket bool
		secret string
	}{
		{name: "token query", server: "https://backup.example/?token=query-secret", secret: "query-secret"},
		{name: "ticket empty fragment", server: "https://backup.example/#", ticket: true},
		{name: "ticket fragment", server: "https://backup.example/#route=fragment-secret", ticket: true, secret: "fragment-secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keyring.MockInit()
			credentialWrites.Store(0)
			path := withTempConfig(t)
			var args []string
			if tc.ticket {
				args = []string{"--user", "root@pam", "--password", "test-password"}
			} else {
				args = []string{"--token-id", "svc@pbs!cli", "--token-secret", "test-token"}
			}
			args = append(args, "--provider", "pbs", "--profile", "blocked")
			_, err := runCLI(t, append([]string{"auth", "login", tc.server}, args...)...)
			const wantErr = "auth login: server URL must not include a query or fragment"
			if err == nil || err.Error() != wantErr {
				t.Fatalf("auth login error = %v, want %q", err, wantErr)
			}
			if tc.secret != "" && strings.Contains(err.Error(), tc.secret) {
				t.Errorf("auth login error exposed URL value %q: %v", tc.secret, err)
			}
			if got := probes.Load(); got != 0 {
				t.Errorf("certificate probe ran %d time(s) before URL rejection", got)
			}
			if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
				t.Errorf("invalid login wrote config file (stat error %v)", statErr)
			}
			if got := credentialWrites.Load(); got != 0 {
				t.Errorf("invalid login attempted %d generated credential writes", got)
			}
		})
	}
}

func TestAuthLoginAcceptsEscapedFragmentPathForPBS(t *testing.T) {
	keyring.MockInit()
	path := withTempConfig(t)
	_, err := runCLI(t, "auth", "login", "https://backup.example/api/%23archive",
		"--provider", "pbs", "--token-id", "svc@pbs!cli", "--token-secret", "backup-secret",
		"--profile", "backup", "--fingerprint", "sha256:AB")
	if err != nil {
		t.Fatalf("auth login with escaped path: %v", err)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := f.Profiles["backup"].Server, "https://backup.example:8007/api/%23archive"; got != want {
		t.Errorf("saved PBS server = %q, want %q", got, want)
	}
}

func TestAuthLoginConcurrentTransactionsCommitDistinctCredentials(t *testing.T) {
	keyring.MockInit()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	root := t.TempDir()
	type transaction struct {
		path, server, secret string
	}
	transactions := []transaction{
		{path: filepath.Join(root, "first", "config.yaml"), server: "https://first.example", secret: "first-secret"},
		{path: filepath.Join(root, "second", "config.yaml"), server: "https://second.example", secret: "second-secret"},
	}
	start := make(chan struct{})
	type result struct {
		transaction transaction
		err         error
	}
	results := make(chan result, len(transactions))
	var workers sync.WaitGroup
	for _, tx := range transactions {
		tx := tx
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			err := commitLoginProfile(tx.path, "lab", tx.secret,
				config.AuthConfig{Type: "token", TokenID: "svc@pve!cli"},
				func(f *config.File, auth config.AuthConfig) error {
					f.Profiles["lab"] = config.Profile{Provider: "pve", Server: tx.server, Auth: auth}
					f.Contexts["lab"] = config.Context{Profile: "lab"}
					f.CurrentContext = "lab"
					return nil
				},
			)
			results <- result{transaction: tx, err: err}
		}()
	}
	close(start)

	committed := make([]result, 0, len(transactions))
	for range transactions {
		committed = append(committed, <-results)
	}
	workers.Wait()
	for _, result := range committed {
		if result.err != nil {
			t.Fatalf("commit %s: %v", result.transaction.path, result.err)
		}
	}

	seenRefs := map[string]bool{}
	for _, result := range committed {
		f, err := config.Load(result.transaction.path)
		if err != nil {
			t.Fatal(err)
		}
		ref := f.Profiles["lab"].Auth.SecretRef
		if seenRefs[ref] {
			t.Errorf("concurrent logins shared generated keyring ref %q", ref)
		}
		seenRefs[ref] = true
		secret, err := config.ResolveSecretRef(ref)
		if err != nil || secret != result.transaction.secret {
			t.Errorf("%s ref %q resolves to %q, %v; want %q", result.transaction.path, ref, secret, err, result.transaction.secret)
		}
	}
	if len(seenRefs) != 2 {
		t.Errorf("committed %d distinct refs, want 2: %#v", len(seenRefs), seenRefs)
	}
	seenGenerations := map[string]bool{}
	for ref := range seenRefs {
		service, account, ok := parseKeyringRef(ref)
		generation, generated := loginCredentialAccountGeneration("lab", account)
		_, nonce, hasNonce := strings.Cut(strings.TrimPrefix(account, "lab:"), ":")
		if !ok || service != keyringCredentialService || !generated || !hasNonce || !isLoginCredentialNonce(nonce) {
			t.Errorf("concurrent commit ref %q is not a unique generated account", ref)
			continue
		}
		seenGenerations[generation] = true
	}
	for _, generation := range []string{"1", "2"} {
		if !seenGenerations[generation] {
			t.Errorf("concurrent commits did not preserve generation %q: %#v", generation, seenGenerations)
		}
	}
	if got, err := keyring.Get(keyringGenerationService, "generation:lab"); err != nil || got != "2" {
		t.Errorf("committed generation high-water = %q, %v; want 2", got, err)
	}
}

func TestAuthLoginGeneratedCredentialTransactionsSerializeAcrossConfigs(t *testing.T) {
	keyring.MockInit()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("TMPDIR", t.TempDir())
	root := t.TempDir()
	failedPath := filepath.Join(root, "failed", "config.yaml")
	winnerPath := filepath.Join(root, "winner", "config.yaml")

	lockPath, err := loginCredentialLockPath()
	if err != nil {
		t.Fatal(err)
	}
	failedAtSave := make(chan struct{})
	finishFailedSave := make(chan struct{})
	var releaseFailedSave sync.Once
	releaseFailed := func() { releaseFailedSave.Do(func() { close(finishFailedSave) }) }
	failedSaveErr := errors.New("injected config save failure")
	update := func(server string) loginProfileUpdate {
		return func(f *config.File, auth config.AuthConfig) error {
			f.Profiles["lab"] = config.Profile{Provider: "pve", Server: server, Auth: auth}
			f.Contexts["lab"] = config.Context{Profile: "lab"}
			f.CurrentContext = "lab"
			return nil
		}
	}

	failedResult := make(chan error, 1)
	failedDone := make(chan struct{})
	winnerDone := make(chan struct{})
	winnerStartedWorker := false
	go func() {
		defer close(failedDone)
		failedResult <- commitLoginProfileWithSave(
			failedPath, "lab", "failed-secret", config.AuthConfig{Type: "token", TokenID: "svc@pve!cli"},
			update("https://failed.example"),
			func(string, *config.File) error {
				close(failedAtSave)
				<-finishFailedSave
				return failedSaveErr
			},
		)
	}()
	t.Cleanup(func() {
		releaseFailed()
		<-failedDone
		if winnerStartedWorker {
			<-winnerDone
		}
	})

	select {
	case <-failedAtSave:
	case <-failedDone:
		t.Fatalf("failed transaction returned before reaching the save callback: %v", <-failedResult)
	case <-time.After(5 * time.Second):
		t.Fatal("failed transaction did not reach its save callback")
	}

	firstLockPath, err := loginCredentialLockPath()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", t.TempDir())
	secondLockPath, err := loginCredentialLockPath()
	if err != nil {
		t.Fatal(err)
	}
	if firstLockPath != secondLockPath {
		t.Fatalf("login lock path changed across TMPDIR values: %q != %q", firstLockPath, secondLockPath)
	}

	// A second descriptor must not acquire the lock while the first transaction
	// has staged its account and is still able to clean it up.
	probeLock := flock.New(lockPath)
	acquired, err := probeLock.TryLock()
	if err != nil {
		t.Fatal(err)
	}
	if acquired {
		_ = probeLock.Unlock()
		t.Fatal("a second advisory lock acquired the account transaction lock")
	}

	winnerResult := make(chan error, 1)
	winnerStartedWorker = true
	go func() {
		winnerResult <- commitLoginProfile(
			winnerPath, "lab", "winner-secret", config.AuthConfig{Type: "token", TokenID: "svc@pve!cli"},
			update("https://winner.example"),
		)
		close(winnerDone)
	}()
	releaseFailed()

	if err := <-failedResult; !errors.Is(err, failedSaveErr) {
		t.Fatalf("failed transaction error = %v, want injected save error", err)
	}
	<-failedDone
	if err := <-winnerResult; err != nil {
		t.Fatalf("winner transaction: %v", err)
	}
	<-winnerDone
	f, err := config.Load(winnerPath)
	if err != nil {
		t.Fatal(err)
	}
	winnerRef := f.Profiles["lab"].Auth.SecretRef
	service, winnerAccount, ok := parseKeyringRef(winnerRef)
	generation, generated := loginCredentialAccountGeneration("lab", winnerAccount)
	if !ok || service != keyringCredentialService || !generated || generation != "1" {
		t.Fatalf("winner secret_ref = %q, want generated lab generation 1", winnerRef)
	}
	secret, err := config.ResolveSecretRef(winnerRef)
	if err != nil || secret != "winner-secret" {
		t.Errorf("winner ref resolves to %q, %v; want winner-secret", secret, err)
	}
	if got, err := keyring.Get(keyringCredentialService, winnerAccount); err != nil || got != "winner-secret" {
		t.Errorf("winner keyring account = %q, %v; want winner-secret", got, err)
	}
	if got, err := keyring.Get(keyringGenerationService, "generation:lab"); err != nil || got != "1" {
		t.Errorf("committed generation high-water = %q, %v; want 1", got, err)
	}
	if _, err := os.Stat(failedPath); !os.IsNotExist(err) {
		t.Errorf("failed config unexpectedly exists (stat error %v)", err)
	}
}

func TestAuthLoginUniqueCredentialsAcrossDisjointLockSets(t *testing.T) {
	store := newSynchronizedLoginCredentialStore()
	previousGet, previousSet, previousDelete := getLoginCredential, storeLoginCredential, deleteLoginCredential
	getLoginCredential = store.Get
	storeLoginCredential = store.Set
	deleteLoginCredential = store.Delete
	t.Cleanup(func() {
		getLoginCredential, storeLoginCredential, deleteLoginCredential = previousGet, previousSet, previousDelete
	})

	root := t.TempDir()
	failedPath := filepath.Join(root, "failed", "config.yaml")
	winnerPath := filepath.Join(root, "winner", "config.yaml")
	lockSetA := []string{filepath.Join(t.TempDir(), "auth-login.lock")}
	lockSetB := []string{filepath.Join(t.TempDir(), "auth-login.lock")}
	if lockSetA[0] == lockSetB[0] {
		t.Fatal("test lock sets unexpectedly share a path")
	}

	saveEntered := make(chan struct {
		path    string
		account string
	}, 2)
	releaseSaves := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseSaves) }) }
	failSaveErr := errors.New("injected save failure")
	type result struct {
		path string
		err  error
	}
	results := make(chan result, 2)
	var workers sync.WaitGroup
	commit := func(path string, lockPaths []string, secret string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		locks, err := acquireLoginCredentialFileLocks(ctx, lockPaths)
		if err != nil {
			return err
		}
		defer func() { warnLoginCredentialUnlockFailure(releaseLoginCredentialFileLocks(locks)) }()
		return commitLoginProfileLocked(path, "lab", secret,
			config.AuthConfig{Type: "token", TokenID: "svc@pve!cli"},
			func(f *config.File, auth config.AuthConfig) error {
				f.Profiles["lab"] = config.Profile{Provider: "pve", Server: "https://" + filepath.Base(filepath.Dir(path)) + ".example", Auth: auth}
				f.Contexts["lab"] = config.Context{Profile: "lab"}
				f.CurrentContext = "lab"
				return nil
			},
			func(path string, f *config.File) error {
				_, account, ok := parseKeyringRef(f.Profiles["lab"].Auth.SecretRef)
				if !ok {
					return errors.New("transaction did not stage a keyring account")
				}
				saveEntered <- struct {
					path    string
					account string
				}{path: path, account: account}
				<-releaseSaves
				if path == failedPath {
					return failSaveErr
				}
				return config.Save(path, f)
			},
		)
	}
	for _, tx := range []struct {
		path, secret string
		locks        []string
	}{
		{path: failedPath, secret: "failed-secret", locks: lockSetA},
		{path: winnerPath, secret: "winner-secret", locks: lockSetB},
	} {
		tx := tx
		workers.Add(1)
		go func() {
			defer workers.Done()
			results <- result{path: tx.path, err: commit(tx.path, tx.locks, tx.secret)}
		}()
	}
	t.Cleanup(func() {
		release()
		workers.Wait()
	})

	staged := make(map[string]string, 2)
	for range 2 {
		select {
		case entry := <-saveEntered:
			staged[entry.path] = entry.account
		case <-time.After(5 * time.Second):
			t.Fatal("overlapping transactions did not both reach config save")
		}
	}
	release()
	for range 2 {
		got := <-results
		if got.path == failedPath {
			if !errors.Is(got.err, failSaveErr) {
				t.Errorf("failed transaction error = %v, want injected save failure", got.err)
			}
		} else if got.err != nil {
			t.Errorf("winning transaction: %v", got.err)
		}
	}
	workers.Wait()

	failedAccount, winnerAccount := staged[failedPath], staged[winnerPath]
	if failedAccount == "" || winnerAccount == "" || failedAccount == winnerAccount {
		t.Fatalf("overlapping transactions used non-unique accounts: failed=%q winner=%q", failedAccount, winnerAccount)
	}
	for _, account := range []string{failedAccount, winnerAccount} {
		generation, ok := loginCredentialAccountGeneration("lab", account)
		_, nonce, hasNonce := strings.Cut(strings.TrimPrefix(account, "lab:"), ":")
		if !ok || generation != "1" || !hasNonce || !isLoginCredentialNonce(nonce) {
			t.Errorf("account %q does not use generation 1 plus an operation nonce", account)
		}
	}
	if _, err := store.Get(keyringCredentialService, failedAccount); !errors.Is(err, keyring.ErrNotFound) {
		t.Errorf("failed save's staged account still exists: %v", err)
	}
	if got, err := store.Get(keyringCredentialService, winnerAccount); err != nil || got != "winner-secret" {
		t.Errorf("failed save damaged winner's committed secret: %q, %v", got, err)
	}
	f, err := config.Load(winnerPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Profiles["lab"].Auth.SecretRef; got != "keyring://"+keyringCredentialService+"/"+winnerAccount {
		t.Errorf("winner config ref = %q, want its unique account %q", got, winnerAccount)
	}
	if _, err := os.Stat(failedPath); !os.IsNotExist(err) {
		t.Errorf("failed config was committed (stat error %v)", err)
	}
}

func TestLoginCredentialLockPathIgnoresXDGAndConfigOverrides(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PVE_CLI_CONFIG", filepath.Join(t.TempDir(), "first.yaml"))
	t.Setenv("TMPDIR", t.TempDir())
	badHome := filepath.Join(t.TempDir(), "home-is-not-a-directory")
	if err := os.WriteFile(badHome, []byte("unwritable home placeholder"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", badHome)
	first, err := loginCredentialLockPath()
	if err != nil {
		t.Fatal(err)
	}

	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("PVE_CLI_CONFIG", filepath.Join(t.TempDir(), "second.yaml"))
	t.Setenv("TMPDIR", t.TempDir())
	second, err := loginCredentialLockPath()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Errorf("login lock path changed with config environment: %q != %q", first, second)
	}
	if strings.Contains(first, filepath.Join(".pve-cli", "auth-login.lock")) {
		t.Errorf("login lock still uses the home-directory path: %q", first)
	}
}

func TestLoginCredentialLockIsSharedAcrossProcessesAndTMPDIRValues(t *testing.T) {
	const probeEnv = "PC_LOGIN_LOCK_PROBE"
	if os.Getenv(probeEnv) == "1" {
		err := withLoginCredentialLockTimeout(100*time.Millisecond, func() error { return nil })
		if err == nil || !strings.Contains(err.Error(), "busy shared login/config lock") {
			t.Fatalf("child process did not wait on the parent's complete lock set: %v", err)
		}
		return
	}

	firstTemp, secondTemp := t.TempDir(), t.TempDir()
	setLoginLockTempEnv(t, firstTemp)
	paths, err := loginCredentialLockPaths()
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- withLoginCredentialLockPathsTimeout(paths, time.Second, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("parent did not acquire the complete login lock set")
	}

	childCtx, cancelChild := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelChild()
	cmd := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestLoginCredentialLockIsSharedAcrossProcessesAndTMPDIRValues$")
	cmd.Env = loginLockProbeEnv(os.Environ(), secondTemp, probeEnv)
	output, childErr := cmd.CombinedOutput()
	childTimedOut := errors.Is(childCtx.Err(), context.DeadlineExceeded)
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("parent lock transaction: %v", err)
	}
	if childTimedOut {
		t.Fatalf("child login-lock probe timed out after parent lock release; output:\n%s", output)
	}
	if childErr != nil {
		t.Fatalf("child login-lock probe failed: %v\n%s", childErr, output)
	}
}

func TestLoginCredentialLockFallsBackFromForeignOwnedCandidateAndKeepsSharedPath(t *testing.T) {
	current, err := currentLoginOSUserIdentity()
	if err != nil {
		t.Fatal(err)
	}
	firstRoot, fallbackRoot := t.TempDir(), t.TempDir()
	firstDir := filepath.Join(firstRoot, loginCredentialLockDirectoryName(current.Uid))
	if err := os.Mkdir(firstDir, 0o700); err != nil {
		t.Fatal(err)
	}
	originalOwnerCheck := loginCredentialLockDirectoryOwnerCheck
	loginCredentialLockDirectoryOwnerCheck = func(path string, info os.FileInfo, userID string) error {
		if path == firstDir {
			return errors.New("directory is owned by a different OS user")
		}
		return originalOwnerCheck(path, info, userID)
	}
	t.Cleanup(func() { loginCredentialLockDirectoryOwnerCheck = originalOwnerCheck })
	if _, err := loginCredentialLockPathsFor(current, []string{firstRoot}); err == nil || !strings.Contains(err.Error(), firstDir) || !strings.Contains(err.Error(), "administrator") {
		t.Fatalf("all-blocked candidate error = %v, want blocked path and administrator recovery guidance", err)
	}

	pathsWithBlockedFirst, err := loginCredentialLockPathsFor(current, []string{firstRoot, fallbackRoot})
	if err != nil {
		t.Fatalf("select safe fallback after foreign-owned first candidate: %v", err)
	}
	wantFallback := filepath.Join(fallbackRoot, loginCredentialLockDirectoryName(current.Uid), "auth-login.lock")
	if len(pathsWithBlockedFirst) != 1 || pathsWithBlockedFirst[0] != wantFallback {
		t.Fatalf("paths with blocked first candidate = %q, want only fallback %q", pathsWithBlockedFirst, wantFallback)
	}

	loginCredentialLockDirectoryOwnerCheck = originalOwnerCheck
	pathsAfterFirstBecomesSafe, err := loginCredentialLockPathsFor(current, []string{firstRoot, fallbackRoot})
	if err != nil {
		t.Fatalf("select paths after first candidate becomes safe: %v", err)
	}
	if len(pathsAfterFirstBecomesSafe) != 2 || pathsAfterFirstBecomesSafe[0] != filepath.Join(firstDir, "auth-login.lock") || pathsAfterFirstBecomesSafe[1] != wantFallback {
		t.Fatalf("ordered paths after first candidate becomes safe = %q, want first then fallback", pathsAfterFirstBecomesSafe)
	}
	if pathsWithBlockedFirst[0] != pathsAfterFirstBecomesSafe[1] {
		t.Fatalf("path set change dropped the shared fallback lock: before=%q after=%q", pathsWithBlockedFirst, pathsAfterFirstBecomesSafe)
	}
}

func TestLoginCredentialLockCandidateSetIsSharedAcrossProcesses(t *testing.T) {
	const (
		probeEnv = "PC_LOGIN_LOCK_CANDIDATES_PROBE"
		rootsEnv = "PC_LOGIN_LOCK_CANDIDATE_ROOTS"
		indexEnv = "PC_LOGIN_LOCK_CANDIDATE_INDEX"
	)
	if os.Getenv(probeEnv) == "1" {
		current, err := currentLoginOSUserIdentity()
		if err != nil {
			t.Fatal(err)
		}
		paths, err := loginCredentialLockPathsFor(current, filepath.SplitList(os.Getenv(rootsEnv)))
		if err != nil {
			t.Fatal(err)
		}
		index, err := strconv.Atoi(os.Getenv(indexEnv))
		if err != nil || index < 0 || index >= len(paths) {
			t.Fatalf("invalid child candidate index %q for %d paths", os.Getenv(indexEnv), len(paths))
		}
		err = withLoginCredentialLockPathsTimeout(paths[index:index+1], 100*time.Millisecond, func() error { return nil })
		if err == nil || !strings.Contains(err.Error(), "busy shared login/config lock") {
			t.Fatalf("child process acquired locked candidate %d: %v", index, err)
		}
		return
	}

	current, err := currentLoginOSUserIdentity()
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{t.TempDir(), t.TempDir()}
	paths, err := loginCredentialLockPathsFor(current, roots)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 {
		t.Fatalf("selected %d candidate/fallback locks, want both: %q", len(paths), paths)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseLocks := func() { releaseOnce.Do(func() { close(release) }) }
	done := make(chan error, 1)
	go func() {
		done <- withLoginCredentialLockPathsTimeout(paths, time.Second, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	finished := false
	t.Cleanup(func() {
		releaseLocks()
		if !finished {
			<-done
		}
	})
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("parent did not acquire both candidate/fallback locks")
	}

	for _, probe := range []struct {
		name  string
		index int
	}{
		{name: "fallback-only", index: 1},
		{name: "preferred-only", index: 0},
	} {
		childCtx, cancelChild := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(childCtx, os.Args[0], "-test.run=^TestLoginCredentialLockCandidateSetIsSharedAcrossProcesses$")
		cmd.Env = append(os.Environ(), probeEnv+"=1", rootsEnv+"="+strings.Join(roots, string(os.PathListSeparator)), indexEnv+"="+strconv.Itoa(probe.index))
		output, childErr := cmd.CombinedOutput()
		childTimedOut := errors.Is(childCtx.Err(), context.DeadlineExceeded)
		cancelChild()
		if childTimedOut || childErr != nil {
			releaseLocks()
			if err := <-done; err != nil {
				finished = true
				t.Fatalf("parent lock transaction: %v", err)
			}
			finished = true
			if childTimedOut {
				t.Fatalf("child %s lock probe timed out after parent lock release\n%s", probe.name, output)
			}
			t.Fatalf("child %s lock probe failed: %v\n%s", probe.name, childErr, output)
		}
	}
	releaseLocks()
	if err := <-done; err != nil {
		finished = true
		t.Fatalf("parent lock transaction: %v", err)
	}
	finished = true
}

func setLoginLockTempEnv(t *testing.T, root string) {
	t.Helper()
	t.Setenv("TMPDIR", root)
	t.Setenv("TMP", root)
	t.Setenv("TEMP", root)
}

func loginLockProbeEnv(environment []string, tempRoot, probeEnv string) []string {
	filtered := make([]string, 0, len(environment)+4)
	for _, entry := range environment {
		key, _, _ := strings.Cut(entry, "=")
		if strings.EqualFold(key, "TMPDIR") || strings.EqualFold(key, "TMP") || strings.EqualFold(key, "TEMP") || strings.EqualFold(key, probeEnv) {
			continue
		}
		filtered = append(filtered, entry)
	}
	return append(filtered,
		"TMPDIR="+tempRoot,
		"TMP="+tempRoot,
		"TEMP="+tempRoot,
		probeEnv+"=1",
	)
}

func TestLoginCredentialLockDirectoryNameIsPerUser(t *testing.T) {
	first := loginCredentialLockDirectoryName("user-one")
	second := loginCredentialLockDirectoryName("user-two")
	if first == second {
		t.Fatalf("different OS users share lock directory name %q", first)
	}
	if got := loginCredentialLockDirectoryName("user-one"); got != first {
		t.Fatalf("same OS user produced unstable lock directory name %q, want %q", got, first)
	}
}

func TestLoginCredentialLockRejectsPrecreatedForeignOwnedDirectory(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "freebsd" && runtime.GOOS != "openbsd" && runtime.GOOS != "netbsd" && runtime.GOOS != "dragonfly" && runtime.GOOS != "solaris" && runtime.GOOS != "aix" && runtime.GOOS != "illumos" {
		t.Skip("OS-specific lock-directory ownership verification is unavailable")
	}
	current, err := currentLoginOSUserIdentity()
	if err != nil {
		t.Fatal(err)
	}
	foreignID := "S-1-5-18"
	if runtime.GOOS == "windows" {
		for _, candidate := range []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-32-545"} {
			if !strings.EqualFold(candidate, current.Uid) {
				foreignID = candidate
				break
			}
		}
	} else {
		uid, parseErr := strconv.ParseUint(current.Uid, 10, 64)
		if parseErr != nil {
			t.Fatalf("parse current UID %q: %v", current.Uid, parseErr)
		}
		foreignID = strconv.FormatUint(uid+1, 10)
	}
	root := t.TempDir()
	occupied := filepath.Join(root, loginCredentialLockDirectoryName(foreignID))
	if err := os.Mkdir(occupied, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err = loginCredentialLockPathFor(&user.User{Uid: foreignID}, root)
	if err == nil || !strings.Contains(err.Error(), "different OS user") {
		t.Fatalf("pre-created lock directory error = %v, want foreign-owner rejection", err)
	}
}

func TestLoginCredentialLockIgnoresUnavailableHomeAndUsesPrivateTempDir(t *testing.T) {
	current, err := currentLoginOSUserIdentity()
	if err != nil {
		t.Fatal(err)
	}
	badHome := filepath.Join(t.TempDir(), "home-is-a-file")
	if err := os.WriteFile(badHome, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockPath, err := loginCredentialLockPathFor(&user.User{Uid: current.Uid, HomeDir: badHome}, t.TempDir())
	if err != nil {
		t.Fatalf("lock path with unavailable home: %v", err)
	}
	if strings.HasPrefix(lockPath, badHome+string(os.PathSeparator)) {
		t.Fatalf("lock path depends on unavailable home: %q", lockPath)
	}

	lock := flock.New(lockPath)
	acquired, err := lock.TryLock()
	if err != nil || !acquired {
		t.Fatalf("acquire lock in private temp namespace: acquired=%t err=%v", acquired, err)
	}
	t.Cleanup(func() { _ = lock.Unlock() })
	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{
			filepath.Dir(lockPath): 0o700,
			lockPath:               0o600,
		} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != want {
				t.Errorf("permissions for %s = %04o, want %04o", path, got, want)
			}
		}
	}
}

func TestLoginCredentialLockWaitIsBoundedAndReleasesCleanly(t *testing.T) {
	lockPath, err := loginCredentialLockPath()
	if err != nil {
		t.Fatal(err)
	}
	held := flock.New(lockPath)
	acquired, err := held.TryLock()
	if err != nil || !acquired {
		t.Fatalf("hold login/config lock: acquired=%t err=%v", acquired, err)
	}
	heldLocked := true
	defer func() {
		if heldLocked {
			_ = held.Unlock()
		}
	}()

	called := false
	err = withLoginCredentialLockTimeout(80*time.Millisecond, func() error {
		called = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "busy shared login/config lock") || !strings.Contains(err.Error(), "retry the command") {
		t.Fatalf("lock wait error = %v, want clear retryable busy-lock message", err)
	}
	if called {
		t.Fatal("operation ran without acquiring the login/config lock")
	}
	if err := held.Unlock(); err != nil {
		t.Fatalf("release held lock: %v", err)
	}
	heldLocked = false
	if err := withLoginCredentialLockTimeout(time.Second, func() error {
		called = true
		return nil
	}); err != nil {
		t.Fatalf("operation after releasing lock: %v", err)
	}
	if !called {
		t.Fatal("operation did not run after the lock was released")
	}
	probe := flock.New(lockPath)
	acquired, err = probe.TryLock()
	if err != nil || !acquired {
		t.Fatalf("wrapper did not release acquired lock: acquired=%t err=%v", acquired, err)
	}
	if err := probe.Unlock(); err != nil {
		t.Fatalf("release probe lock: %v", err)
	}
}

func TestLoginCredentialLockRetriesContentionErrors(t *testing.T) {
	for _, contention := range []syscall.Errno{syscall.EAGAIN, syscall.EACCES} {
		t.Run(contention.Error(), func(t *testing.T) {
			originalTry := tryLoginCredentialFileLock
			var attempts atomic.Int32
			tryLoginCredentialFileLock = func(ctx context.Context, lock *flock.Flock, retry time.Duration) (bool, error) {
				if attempts.Add(1) == 1 {
					return false, contention
				}
				return lock.TryLockContext(ctx, retry)
			}
			t.Cleanup(func() { tryLoginCredentialFileLock = originalTry })

			called := false
			err := withLoginCredentialLockPathsTimeout([]string{filepath.Join(t.TempDir(), "contention.lock")}, time.Second, func() error {
				called = true
				return nil
			})
			if err != nil {
				t.Fatalf("lock acquisition after %v: %v", contention, err)
			}
			if !called || attempts.Load() < 2 {
				t.Fatalf("contention %v was not retried: callback=%t attempts=%d", contention, called, attempts.Load())
			}
		})
	}
}

func TestLoginCredentialLockOpenPermissionErrorFailsImmediately(t *testing.T) {
	path := filepath.Join(t.TempDir(), "permission.lock")
	permissionErr := &os.PathError{Op: "open", Path: path, Err: syscall.EACCES}
	originalTry := tryLoginCredentialFileLock
	attempts := 0
	tryLoginCredentialFileLock = func(context.Context, *flock.Flock, time.Duration) (bool, error) {
		attempts++
		return false, permissionErr
	}
	t.Cleanup(func() { tryLoginCredentialFileLock = originalTry })

	called := false
	err := withLoginCredentialLockPathsTimeout([]string{path}, time.Second, func() error {
		called = true
		return nil
	})
	if !errors.Is(err, syscall.EACCES) || !strings.Contains(err.Error(), path) {
		t.Fatalf("lock-open error = %v, want immediate EACCES naming %q", err, path)
	}
	if attempts != 1 || called {
		t.Fatalf("permission failure attempts=%d callback=%t; want one attempt and no transaction", attempts, called)
	}
}

func TestLoginCredentialFileLocksDeduplicateHardlinks(t *testing.T) {
	dir := t.TempDir()
	firstPath := filepath.Join(dir, "first.lock")
	secondPath := filepath.Join(dir, "second.lock")
	if err := os.WriteFile(firstPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(firstPath, secondPath); err != nil {
		t.Skipf("create hardlink alias: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	locks, err := acquireLoginCredentialFileLocks(ctx, []string{secondPath, firstPath})
	if err != nil {
		t.Fatalf("acquire hardlink aliases: %v", err)
	}
	defer func() { warnLoginCredentialUnlockFailure(releaseLoginCredentialFileLocks(locks)) }()
	if len(locks) != 1 {
		t.Errorf("acquired lock count = %d, want 1", len(locks))
	}
}

func TestLoginCredentialFileLocksRejectSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.lock")
	link := filepath.Join(dir, "link.lock")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("create symlink: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := acquireLoginCredentialFileLocks(ctx, []string{link}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink lock path error = %v, want rejection", err)
	}
}

func TestLoginCredentialLockNonContentionErrorFailsClosed(t *testing.T) {
	root := t.TempDir()
	firstPath := filepath.Join(root, "first.lock")
	secondPath := filepath.Join(root, "second.lock")
	lockFailure := errors.New("injected lock I/O failure")
	originalTry := tryLoginCredentialFileLock
	tryLoginCredentialFileLock = func(ctx context.Context, lock *flock.Flock, retry time.Duration) (bool, error) {
		if lock.Path() == secondPath {
			return false, lockFailure
		}
		return lock.TryLockContext(ctx, retry)
	}
	t.Cleanup(func() { tryLoginCredentialFileLock = originalTry })

	called := false
	err := withLoginCredentialLockPathsTimeout([]string{firstPath, secondPath}, time.Second, func() error {
		called = true
		return nil
	})
	if !errors.Is(err, lockFailure) {
		t.Fatalf("lock error = %v, want injected non-contention error", err)
	}
	if called {
		t.Fatal("transaction ran with only a partial lock set")
	}
	probe := flock.New(firstPath)
	acquired, probeErr := probe.TryLock()
	if probeErr != nil || !acquired {
		t.Fatalf("first lock remained held after later lock failure: acquired=%t err=%v", acquired, probeErr)
	}
	if err := probe.Unlock(); err != nil {
		t.Fatalf("release first-lock probe: %v", err)
	}
}

func TestLoginCredentialProcessGateWaitIsBounded(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- withLoginCredentialLockTimeout(time.Second, func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("first process-local lock transaction did not enter")
	}

	called := false
	err := withLoginCredentialLockTimeout(80*time.Millisecond, func() error {
		called = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "busy shared login/config lock") {
		t.Errorf("process-gate wait error = %v, want bounded busy-lock error", err)
	}
	if called {
		t.Error("transaction ran while another same-process transaction held the process gate")
	}
	close(release)
	if err := <-firstDone; err != nil {
		t.Fatalf("first process-local lock transaction: %v", err)
	}
}

func TestLoginCredentialUnlockFailureDoesNotFailCommittedConfig(t *testing.T) {
	keyring.MockInit()
	t.Cleanup(keyring.MockInit)
	path := withTempConfig(t)
	originalUnlock := unlockLoginCredentialFileLock
	simulatedUnlockErr := errors.New("simulated unlock failure")
	unlockLoginCredentialFileLock = func(lock *flock.Flock) error {
		if err := lock.Unlock(); err != nil {
			return err
		}
		return simulatedUnlockErr
	}
	t.Cleanup(func() { unlockLoginCredentialFileLock = originalUnlock })

	saveSucceeded := false
	var commitErr error
	warning := captureStderr(t, func() {
		commitErr = commitLoginProfileWithSave(
			path,
			"unlock-warning",
			"test-secret",
			config.AuthConfig{Type: "token", TokenID: "svc@pve!cli"},
			func(f *config.File, auth config.AuthConfig) error {
				f.Profiles["unlock-warning"] = config.Profile{Provider: "pve", Server: "https://pve.example:8006", Auth: auth}
				f.Contexts["unlock-warning"] = config.Context{Profile: "unlock-warning"}
				f.CurrentContext = "unlock-warning"
				return nil
			},
			func(path string, f *config.File) error {
				if err := config.Save(path, f); err != nil {
					return err
				}
				saveSucceeded = true
				return nil
			},
		)
	})
	if !saveSucceeded {
		t.Fatal("test config save did not succeed")
	}
	if commitErr != nil {
		t.Fatalf("successful config commit returned unlock failure: %v", commitErr)
	}
	if !strings.Contains(warning, "warning: could not release shared login/config lock") || !strings.Contains(warning, simulatedUnlockErr.Error()) {
		t.Fatalf("unlock failure warning = %q, want stderr warning with simulated error", warning)
	}
	f, err := config.Load(path)
	if err != nil {
		t.Fatalf("load committed config: %v", err)
	}
	if f.Profiles["unlock-warning"].Server != "https://pve.example:8006" {
		t.Fatalf("successful config save was not preserved: %+v", f.Profiles["unlock-warning"])
	}

	primaryErr := errors.New("primary transaction failure")
	var transactionErr error
	primaryWarning := captureStderr(t, func() {
		transactionErr = withLoginCredentialLockTimeout(time.Second, func() error { return primaryErr })
	})
	if !errors.Is(transactionErr, primaryErr) {
		t.Fatalf("unlock failure replaced primary transaction error: %v", transactionErr)
	}
	if !strings.Contains(primaryWarning, simulatedUnlockErr.Error()) {
		t.Fatalf("primary-error unlock warning = %q, want simulated unlock warning", primaryWarning)
	}
}

func TestAuthLoginWithExplicitConfigWhenUserConfigDirUnavailable(t *testing.T) {
	keyring.MockInit()
	t.Cleanup(keyring.MockInit)
	previousStore := storeLoginCredential
	storeLoginCredential = func(service, account, secret string) error {
		if service == keyringCredentialService {
			return errors.New("keyring write unavailable for test")
		}
		return keyring.Set(service, account, secret)
	}
	t.Cleanup(func() { storeLoginCredential = previousStore })
	cfg := filepath.Join(t.TempDir(), "explicit", "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", cfg)
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("APPDATA", "")
	if _, err := os.UserConfigDir(); err == nil {
		t.Fatal("test setup unexpectedly has a usable user config directory")
	}

	_, err := runCLI(t, "auth", "login", "https://pve.example:8006",
		"--token-id", "svc@pve!cli", "--token-secret", "inline-fallback",
		"--fingerprint", "sha256:AB", "--profile", "explicit")
	if err != nil {
		t.Fatalf("auth login with explicit config and unavailable user config dir: %v", err)
	}
	f, err := config.Load(cfg)
	if err != nil {
		t.Fatalf("load explicit config: %v", err)
	}
	if got := f.Profiles["explicit"].Auth.Secret; got != "inline-fallback" {
		t.Errorf("inline fallback secret = %q, want inline-fallback", got)
	}
}

func TestAuthLoginWithExplicitConfigWhenAccountHomeIsUnavailable(t *testing.T) {
	keyring.MockInit()
	previousCurrentUser := currentLoginOSUser
	current, err := currentLoginOSUserIdentity()
	if err != nil {
		t.Fatal(err)
	}
	homeFile := filepath.Join(t.TempDir(), "home-is-not-a-directory")
	if err := os.WriteFile(homeFile, []byte("not a writable home"), 0o600); err != nil {
		t.Fatal(err)
	}
	currentLoginOSUser = func() (*user.User, error) {
		return &user.User{Uid: current.Uid, Username: current.Username, HomeDir: homeFile}, nil
	}
	t.Cleanup(func() { currentLoginOSUser = previousCurrentUser })
	t.Cleanup(keyring.MockInit)
	cfg := filepath.Join(t.TempDir(), "explicit", "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", cfg)

	if _, err := runCLI(t, "auth", "login", "https://pve.example:8006",
		"--token-id", "svc@pve!cli", "--token-secret", "home-independent-secret",
		"--fingerprint", "sha256:AB", "--profile", "explicit"); err != nil {
		t.Fatalf("auth login with writable explicit config and unavailable home: %v", err)
	}
	f, err := config.Load(cfg)
	if err != nil {
		t.Fatalf("load explicit config: %v", err)
	}
	if got := f.Profiles["explicit"].Auth.SecretRef; got == "" {
		t.Error("explicit config was not saved with a keyring credential reference")
	}
}
