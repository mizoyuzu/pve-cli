package cli

import (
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
	"testing"
	"time"

	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"
)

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
	var probes atomic.Int32
	probeServerCert = func(string, time.Duration) (string, bool, error) {
		probes.Add(1)
		return "", false, nil
	}
	t.Cleanup(func() { probeServerCert = originalProbe })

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
			if _, getErr := keyring.Get(keyringCredentialService, "blocked:1"); getErr == nil {
				t.Error("invalid login saved a keyring credential")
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
				func(f *config.File, auth config.AuthConfig) {
					f.Profiles["lab"] = config.Profile{Provider: "pve", Server: tx.server, Auth: auth}
					f.Contexts["lab"] = config.Context{Profile: "lab"}
					f.CurrentContext = "lab"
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
	for _, generation := range []string{"lab:1", "lab:2"} {
		ref := "keyring://pve-cli.credentials/" + generation
		if !seenRefs[ref] {
			t.Errorf("concurrent commits did not preserve generation ref %q: %#v", ref, seenRefs)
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
		return func(f *config.File, auth config.AuthConfig) {
			f.Profiles["lab"] = config.Profile{Provider: "pve", Server: server, Auth: auth}
			f.Contexts["lab"] = config.Context{Profile: "lab"}
			f.CurrentContext = "lab"
		}
	}

	failedResult := make(chan error, 1)
	failedDone := make(chan struct{})
	failedJoined := false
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
		if failedJoined {
			return
		}
		select {
		case <-failedDone:
			failedJoined = true
		case <-time.After(5 * time.Second):
			t.Error("failed transaction worker did not finish after releasing its save callback")
		}
	})

	select {
	case <-failedAtSave:
	case <-failedDone:
		failedJoined = true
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

	winnerStarted := make(chan struct{})
	winnerDone := make(chan error, 1)
	go func() {
		close(winnerStarted)
		winnerDone <- commitLoginProfile(
			winnerPath, "lab", "winner-secret", config.AuthConfig{Type: "token", TokenID: "svc@pve!cli"},
			update("https://winner.example"),
		)
	}()
	<-winnerStarted
	releaseFailed()

	if err := <-failedResult; !errors.Is(err, failedSaveErr) {
		t.Fatalf("failed transaction error = %v, want injected save error", err)
	}
	<-failedDone
	failedJoined = true
	if err := <-winnerDone; err != nil {
		t.Fatalf("winner transaction: %v", err)
	}
	f, err := config.Load(winnerPath)
	if err != nil {
		t.Fatal(err)
	}
	const winnerRef = "keyring://pve-cli.credentials/lab:1"
	if got := f.Profiles["lab"].Auth.SecretRef; got != winnerRef {
		t.Fatalf("winner secret_ref = %q, want %q", got, winnerRef)
	}
	secret, err := config.ResolveSecretRef(winnerRef)
	if err != nil || secret != "winner-secret" {
		t.Errorf("winner ref resolves to %q, %v; want winner-secret", secret, err)
	}
	if got, err := keyring.Get(keyringCredentialService, "lab:1"); err != nil || got != "winner-secret" {
		t.Errorf("winner keyring account = %q, %v; want winner-secret", got, err)
	}
	if got, err := keyring.Get(keyringGenerationService, "generation:lab"); err != nil || got != "1" {
		t.Errorf("failed transaction advanced committed generation to %q, %v; want 1", got, err)
	}
	if _, err := os.Stat(failedPath); !os.IsNotExist(err) {
		t.Errorf("failed config unexpectedly exists (stat error %v)", err)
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

	cmd := exec.Command(os.Args[0], "-test.run=^TestLoginCredentialLockIsSharedAcrossProcessesAndTMPDIRValues$")
	cmd.Env = loginLockProbeEnv(os.Environ(), secondTemp, probeEnv)
	output, childErr := cmd.CombinedOutput()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("parent lock transaction: %v", err)
	}
	if childErr != nil {
		t.Fatalf("child login-lock probe failed: %v\n%s", childErr, output)
	}
}

func TestLoginCredentialLockFallsBackFromForeignOwnedCandidateAndKeepsSharedPath(t *testing.T) {
	current, err := user.Current()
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
	)
	if os.Getenv(probeEnv) == "1" {
		current, err := user.Current()
		if err != nil {
			t.Fatal(err)
		}
		paths, err := loginCredentialLockPathsFor(current, filepath.SplitList(os.Getenv(rootsEnv)))
		if err != nil {
			t.Fatal(err)
		}
		err = withLoginCredentialLockPathsTimeout(paths, 100*time.Millisecond, func() error { return nil })
		if err == nil || !strings.Contains(err.Error(), "busy shared login/config lock") {
			t.Fatalf("child process did not wait on the same candidate/fallback set: %v", err)
		}
		return
	}

	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	roots := []string{t.TempDir(), t.TempDir()}
	paths, err := loginCredentialLockPathsFor(current, roots)
	if err != nil {
		t.Fatal(err)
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

	cmd := exec.Command(os.Args[0], "-test.run=^TestLoginCredentialLockCandidateSetIsSharedAcrossProcesses$")
	cmd.Env = append(os.Environ(), probeEnv+"=1", rootsEnv+"="+strings.Join(roots, string(os.PathListSeparator)))
	output, childErr := cmd.CombinedOutput()
	releaseLocks()
	if err := <-done; err != nil {
		finished = true
		t.Fatalf("parent lock transaction: %v", err)
	}
	finished = true
	if childErr != nil {
		t.Fatalf("child candidate/fallback lock probe failed: %v\n%s", childErr, output)
	}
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
	current, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	foreignID := current.Uid + ".foreign"
	if runtime.GOOS != "windows" {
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
	current, err := user.Current()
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
			func(f *config.File, auth config.AuthConfig) {
				f.Profiles["unlock-warning"] = config.Profile{Provider: "pve", Server: "https://pve.example:8006", Auth: auth}
				f.Contexts["unlock-warning"] = config.Context{Profile: "unlock-warning"}
				f.CurrentContext = "unlock-warning"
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
	current, err := user.Current()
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
