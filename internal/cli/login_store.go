package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/gofrs/flock"
	"github.com/zalando/go-keyring"

	"github.com/ciroiriarte/pve-cli/internal/config"
)

type loginProfileUpdate func(*config.File, config.AuthConfig) error

const (
	loginCredentialLockTimeout = 30 * time.Second
	loginCredentialLockRetry   = 50 * time.Millisecond
)

// storeLoginCredential is the keyring write seam used to test a failed Set
// after the candidate account has been confirmed absent.
var storeLoginCredential = keyring.Set

// saveLoginProfileConfig lets command-level tests inject a deterministic config
// commit failure after successful ticket verification.
var saveLoginProfileConfig = config.Save

// getLoginCredential and deleteLoginCredential keep the transaction's keyring
// operations injectable for concurrency-safe tests.
var getLoginCredential = keyring.Get
var deleteLoginCredential = keyring.Delete

// currentLoginOSUser is replaced in tests to simulate an unavailable home
// directory without changing the process-wide OS account.
var currentLoginOSUser = currentLoginOSUserIdentity

// loginCredentialLockDirectoryOwnerCheck is a test seam for simulating a
// foreign-owned per-user lock directory while exercising fallback selection.
var loginCredentialLockDirectoryOwnerCheck = verifyLoginLockDirectoryOwner

// unlockLoginCredentialFileLock is a test seam for verifying that a failed
// unlock is reported without changing a committed transaction's result.
var unlockLoginCredentialFileLock = func(lock *flock.Flock) error { return lock.Unlock() }

// tryLoginCredentialFileLock is a test seam for retrying platform-specific
// lock-contention errors without depending on the host OS's fcntl behavior.
var tryLoginCredentialFileLock = func(ctx context.Context, lock *flock.Flock, retry time.Duration) (bool, error) {
	return lock.TryLockContext(ctx, retry)
}

// loginCredentialProcessGateAttemptObserver is a test seam that signals when a
// transaction reaches process-level lock acquisition.
var loginCredentialProcessGateAttemptObserver func()

// loginCredentialLockPathsLoader is replaceable in tests that simulate
// processes with different temporary-filesystem namespaces.
var loginCredentialLockPathsLoader = loginCredentialLockPaths

func newLoginCredentialNonce() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce[:]), nil
}

// loginCredentialProcessGate prevents same-process lock attempts from opening
// and closing multiple descriptors for the same inode on fcntl-based systems.
// POSIX record locks belong to the process and closing any descriptor for the
// inode can release them, even when another descriptor acquired the lock.
var loginCredentialProcessGate = make(chan struct{}, 1)

// commitLoginProfile coordinates generated credential allocation and the config
// commit among processes that share the selected OS lock inodes. The unique
// account nonce keeps keyring writes isolated even when filesystem namespaces
// differ; the lock also covers config edits, rollback, and high-water updates.
func commitLoginProfile(path, profile, credential string, auth config.AuthConfig, update loginProfileUpdate) error {
	return commitLoginProfileWithSave(path, profile, credential, auth, update, saveLoginProfileConfig)
}

// commitLoginProfileWithoutKeyring saves a token profile whose secret is
// already represented by a caller-supplied environment reference. It avoids
// every keyring operation, including candidate inspection and cleanup.
func commitLoginProfileWithoutKeyring(path, profile string, auth config.AuthConfig, update loginProfileUpdate) error {
	return withLoginCredentialConfigLock(path, func() error {
		return commitLoginProfileLockedMode(path, profile, "", auth, update, saveLoginProfileConfig, false)
	})
}

// preflightLoginCredentialCandidate confirms under the config/keyring lock that
// a fresh generated credential account can be inspected before a one-time
// recovery code is sent. The commit path repeats this check under lock immediately
// before writing so preflight never substitutes for final uniqueness checking.
func preflightLoginCredentialCandidate(path, profile string) error {
	return withLoginCredentialConfigLock(path, func() error {
		f, err := config.Load(path)
		if err != nil {
			return err
		}
		if _, err := nextUnusedLoginKeyringAccount(f, profile, readLoginKeyringGeneration(profile)); err != nil {
			return fmt.Errorf("inspect keyring before sending a recovery code: %w", err)
		}
		return nil
	})
}

// commitLoginProfileWithSave allows tests to inject a failed/overlapping config
// save while exercising the same real OS-level lock and keyring transaction.
func commitLoginProfileWithSave(
	path, profile, credential string,
	auth config.AuthConfig,
	update loginProfileUpdate,
	saveConfig func(string, *config.File) error,
) error {
	return withLoginCredentialConfigLock(path, func() error {
		return commitLoginProfileLocked(path, profile, credential, auth, update, saveConfig)
	})
}

// commitLoginProfileLocked performs the config/keyring transaction. The caller
// holds its chosen OS lock set; tests also exercise this body under deliberately
// disjoint sets to prove credential isolation does not rely on inode sharing.
func commitLoginProfileLocked(
	path, profile, credential string,
	auth config.AuthConfig,
	update loginProfileUpdate,
	saveConfig func(string, *config.File) error,
) error {
	return commitLoginProfileLockedMode(path, profile, credential, auth, update, saveConfig, true)
}

func commitLoginProfileLockedMode(
	path, profile, credential string,
	auth config.AuthConfig,
	update loginProfileUpdate,
	saveConfig func(string, *config.File) error,
	useKeyring bool,
) error {
	f, err := config.Load(path)
	if err != nil {
		return err
	}
	if f.Profiles == nil {
		f.Profiles = map[string]config.Profile{}
	}
	if f.Contexts == nil {
		f.Contexts = map[string]config.Context{}
	}
	previousSecretRef := f.Profiles[profile].Auth.SecretRef

	stagedAccount := ""
	credentialStoredInKeyring := false
	if useKeyring {
		// The numeric generation is a best-effort per-profile high-water mark.
		// The random suffix makes each staged keyring operation unique even when
		// separate processes cannot share the same filesystem lock inode.
		var accountErr error
		stagedAccount, accountErr = nextUnusedLoginKeyringAccount(f, profile, readLoginKeyringGeneration(profile))
		if accountErr != nil {
			// A failed lookup is not evidence that the candidate is unused. Do not
			// silently downgrade to plaintext config storage in this case.
			return fmt.Errorf("inspect keyring before storing login credential: %w", accountErr)
		}
		if err := storeLoginCredential(keyringCredentialService, stagedAccount, credential); err != nil {
			// Don't include the keyring's error text here: it is produced by an
			// operation that received the credential and should not be trusted to
			// redact it.
			fmt.Fprintln(stderrWriter(), "[pc] keyring write failed; storing credential in config file")
			auth.Secret = credential
		} else {
			credentialStoredInKeyring = true
			auth.SecretRef = fmt.Sprintf("keyring://%s/%s", keyringCredentialService, stagedAccount)
		}
	} else if auth.Type != "token" || auth.SecretRef == "" || auth.Secret != "" || !strings.HasPrefix(auth.SecretRef, "env:") || strings.TrimPrefix(auth.SecretRef, "env:") == "" {
		return fmt.Errorf("keyring-free login requires token auth with an env:NAME secret reference")
	}

	if err := update(f, auth); err != nil {
		cleanupStagedLoginCredential(stagedAccount, credentialStoredInKeyring)
		return err
	}
	if saveConfig == nil {
		saveConfig = config.Save
	}
	if err := saveConfig(path, f); err != nil {
		cleanupStagedLoginCredential(stagedAccount, credentialStoredInKeyring)
		return err
	}
	if credentialStoredInKeyring {
		generation, _ := loginCredentialAccountGeneration(profile, stagedAccount)
		if err := storeLoginCredential(keyringGenerationService, "generation:"+profile, generation); err != nil {
			fmt.Fprintf(stderrWriter(), "[pc] warning: could not record the keyring credential generation for profile %q: %v\n", profile, err)
		}
	}
	warnRetainedReplacedLoginCredential(previousSecretRef, f.Profiles[profile].Auth.SecretRef)
	return nil
}

// Replaced keyring entries are deliberately retained. A keyring URI does not
// establish that pc owns the entry or that this YAML is its only consumer.
func warnRetainedReplacedLoginCredential(previousRef, nextRef string) {
	previousService, previousAccount, previousOK := parseKeyringRef(previousRef)
	nextService, nextAccount, nextOK := parseKeyringRef(nextRef)
	if !previousOK || (nextOK && sameLoginKeyringRefIdentity(previousService, previousAccount, nextService, nextAccount, runtime.GOOS == "windows")) {
		return
	}
	fmt.Fprintln(stderrWriter(), "[pc] previous keyring credential retained; pc cannot determine whether other config files, applications, or backups still reference it")
}

func sameLoginKeyringRefIdentity(serviceA, accountA, serviceB, accountB string, caseInsensitive bool) bool {
	targetA, targetB := serviceA+"/"+accountA, serviceB+"/"+accountB
	if caseInsensitive {
		return strings.EqualFold(targetA, targetB)
	}
	return targetA == targetB
}

func cleanupStagedLoginCredential(account string, stored bool) {
	if !stored {
		return
	}
	if err := deleteLoginCredential(keyringCredentialService, account); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		fmt.Fprintf(os.Stderr, "[pc] warning: could not remove staged keyring credential after config save failed: %v\n", err)
	}
}

func withLoginCredentialLock(fn func() error) (retErr error) {
	return withLoginCredentialLockTimeout(loginCredentialLockTimeout, fn)
}

func withLoginCredentialLockTimeout(timeout time.Duration, fn func() error) (retErr error) {
	return withLoginCredentialLockPathLoaderTimeout(timeout, loginCredentialLockPathsLoader, fn)
}

// withLoginCredentialConfigLock adds a lock beside the selected config file to
// the stable system lock candidates. The config-directory lock coordinates
// writers that see different temporary filesystem inodes but share the YAML.
func withLoginCredentialConfigLock(path string, fn func() error) error {
	return withLoginCredentialConfigLockPathLoaderTimeout(path, loginCredentialLockTimeout, loginCredentialLockPathsLoader, fn)
}

func withLoginCredentialConfigLockPathLoaderTimeout(path string, timeout time.Duration, loadPaths func() ([]string, error), fn func() error) error {
	return withLoginCredentialLockPathLoaderTimeout(timeout, func() ([]string, error) {
		paths, err := loadPaths()
		if err != nil {
			return nil, err
		}
		configLockPath, err := loginConfigFileLockPath(path)
		if err != nil {
			return nil, err
		}
		return append(paths, configLockPath), nil
	}, fn)
}

func withLoginCredentialLockPathsTimeout(paths []string, timeout time.Duration, fn func() error) (retErr error) {
	return withLoginCredentialLockPathLoaderTimeout(timeout, func() ([]string, error) { return paths, nil }, fn)
}

func withLoginCredentialLockPathLoaderTimeout(timeout time.Duration, loadPaths func() ([]string, error), fn func() error) (retErr error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := acquireLoginCredentialProcessGate(ctx); err != nil {
		return loginCredentialLockTimeoutOrError(timeout, err)
	}
	defer releaseLoginCredentialProcessGate()

	paths, err := loadPaths()
	if err != nil {
		return err
	}
	locks, err := acquireLoginCredentialFileLocks(ctx, paths)
	if err != nil {
		return loginCredentialLockTimeoutOrError(timeout, err)
	}
	if err := ctx.Err(); err != nil {
		warnLoginCredentialUnlockFailure(releaseLoginCredentialFileLocks(locks))
		return loginCredentialLockTimeoutOrError(timeout, err)
	}
	defer func() {
		warnLoginCredentialUnlockFailure(releaseLoginCredentialFileLocks(locks))
	}()
	return fn()
}

func acquireLoginCredentialFileLocks(ctx context.Context, paths []string) ([]*flock.Flock, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("no shared login/config lock paths were selected")
	}
	orderedPaths := append([]string(nil), paths...)
	sort.Strings(orderedPaths)
	uniquePaths := make([]string, 0, len(orderedPaths))
	identities := make([]os.FileInfo, 0, len(orderedPaths))
	for _, path := range orderedPaths {
		info, err := prepareLoginCredentialLockFile(path)
		if err != nil {
			return nil, fmt.Errorf("prepare shared login/config lock path %q: %w", path, err)
		}
		duplicate := false
		for _, identity := range identities {
			if os.SameFile(info, identity) {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		uniquePaths = append(uniquePaths, path)
		identities = append(identities, info)
	}

	locks := make([]*flock.Flock, 0, len(uniquePaths))
	for _, path := range uniquePaths {
		lock := flock.New(path, flock.SetFlag(loginCredentialLockFileFlags()))
		for {
			acquired, err := tryLoginCredentialFileLock(ctx, lock, loginCredentialLockRetry)
			if err != nil {
				if acquired {
					locks = append(locks, lock)
				}
				if ctx.Err() != nil {
					warnLoginCredentialUnlockFailure(releaseLoginCredentialFileLocks(locks))
					return nil, ctx.Err()
				}
				if !isLoginCredentialLockContention(err) {
					warnLoginCredentialUnlockFailure(releaseLoginCredentialFileLocks(locks))
					return nil, fmt.Errorf("lock shared login/config path %q: %w", path, err)
				}
			}
			if acquired {
				locks = append(locks, lock)
				break
			}
			if err := waitForLoginCredentialLockRetry(ctx); err != nil {
				warnLoginCredentialUnlockFailure(releaseLoginCredentialFileLocks(locks))
				return nil, err
			}
		}
	}
	return locks, nil
}

// prepareLoginCredentialLockFile creates a missing lock file without replacing
// an existing path, and rejects symlinks and non-regular files. The Lstat/Stat
// identity check detects a path swapped while it is inspected. POSIX inspection
// and flock opens also use O_NOFOLLOW, so a symlink race fails closed.
func prepareLoginCredentialLockFile(path string) (os.FileInfo, error) {
	for {
		linkInfo, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			f, createErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR|loginCredentialLockFileNoFollowFlag(), 0o600)
			if errors.Is(createErr, os.ErrExist) {
				continue
			}
			if createErr != nil {
				return nil, createErr
			}
			openedInfo, statErr := f.Stat()
			closeErr := f.Close()
			if statErr != nil {
				return nil, statErr
			}
			if closeErr != nil {
				return nil, closeErr
			}
			linkInfo, err = os.Lstat(path)
			if err != nil {
				return nil, err
			}
			if !linkInfo.Mode().IsRegular() || !os.SameFile(openedInfo, linkInfo) {
				return nil, fmt.Errorf("lock file changed while being created or is not a regular file")
			}
			return openedInfo, nil
		}
		if err != nil {
			return nil, err
		}
		if linkInfo.Mode()&os.ModeSymlink != 0 || !linkInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("lock path is a symlink or not a regular file")
		}

		f, err := os.OpenFile(path, os.O_RDONLY|loginCredentialLockFileNoFollowFlag(), 0)
		if err != nil {
			return nil, err
		}
		openedInfo, statErr := f.Stat()
		closeErr := f.Close()
		if statErr != nil {
			return nil, statErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if !openedInfo.Mode().IsRegular() || !os.SameFile(linkInfo, openedInfo) {
			return nil, fmt.Errorf("lock file changed while being inspected")
		}
		return openedInfo, nil
	}
}

// loginConfigFileLockPath places a persistent advisory lock next to the
// canonical config target. Resolving the existing target (or its deepest
// existing parent) makes aliases to the same YAML converge on one lock path.
func loginConfigFileLockPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("config path is empty")
	}
	absolute, err := absoluteLoginConfigPath(path)
	if err != nil {
		return "", fmt.Errorf("resolve config path for locking: %w", err)
	}
	canonical, err := resolveLoginConfigPath(absolute)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(canonical)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create config directory for lock %q: %w", dir, err)
	}
	return filepath.Join(dir, "."+filepath.Base(canonical)+".pve-cli.lock"), nil
}

func resolveLoginConfigPath(path string) (string, error) {
	absolute, err := absoluteLoginConfigPath(path)
	if err != nil {
		return "", err
	}
	volume := filepath.VolumeName(absolute)
	remaining := strings.TrimPrefix(absolute, volume)
	if filepath.Separator == '\\' {
		remaining = strings.ReplaceAll(remaining, "/", `\`)
	}
	current := volume + string(filepath.Separator)
	for _, part := range strings.Split(remaining, string(filepath.Separator)) {
		switch part {
		case "", ".":
			continue
		case "..":
			parent := filepath.Dir(current)
			if parent != current {
				current = parent
			}
		default:
			candidate := filepath.Join(current, part)
			resolved, err := filepath.EvalSymlinks(candidate)
			if err == nil {
				current = resolved
				continue
			}
			if !os.IsNotExist(err) {
				return "", fmt.Errorf("resolve config path for locking: %w", err)
			}
			current = candidate
		}
	}
	return filepath.Clean(current), nil
}

func absoluteLoginConfigPath(path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve current directory for config lock: %w", err)
	}
	if filepath.Separator == '\\' && (strings.HasPrefix(path, `\`) || strings.HasPrefix(path, "/")) {
		root := filepath.VolumeName(cwd) + string(filepath.Separator)
		return root + strings.TrimLeft(path, `/\`), nil
	}
	volume := filepath.VolumeName(path)
	if volume != "" {
		if !strings.EqualFold(volume, filepath.VolumeName(cwd)) {
			return filepath.Abs(path)
		}
		path = strings.TrimPrefix(path, volume)
	}
	return cwd + string(filepath.Separator) + path, nil
}

func isLoginCredentialLockContention(err error) bool {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr.Op == "open" {
		// EACCES while opening the coordination file is a permissions failure,
		// not advisory-lock contention. Retrying it only hides the path error
		// until the transaction's overall timeout.
		return false
	}
	return errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK)
}

func waitForLoginCredentialLockRetry(ctx context.Context) error {
	timer := time.NewTimer(loginCredentialLockRetry)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func releaseLoginCredentialFileLocks(locks []*flock.Flock) error {
	var unlockErrors []error
	for i := len(locks) - 1; i >= 0; i-- {
		if err := unlockLoginCredentialFileLock(locks[i]); err != nil {
			unlockErrors = append(unlockErrors, err)
		}
	}
	return errors.Join(unlockErrors...)
}

func warnLoginCredentialUnlockFailure(err error) {
	if err != nil {
		fmt.Fprintf(stderrWriter(), "[pc] warning: could not release shared login/config lock: %v\n", err)
	}
}

func acquireLoginCredentialProcessGate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if loginCredentialProcessGateAttemptObserver != nil {
		loginCredentialProcessGateAttemptObserver()
	}
	select {
	case loginCredentialProcessGate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-loginCredentialProcessGate
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func releaseLoginCredentialProcessGate() {
	<-loginCredentialProcessGate
}

func loginCredentialLockTimeoutOrError(timeout time.Duration, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("timed out after %s waiting for the busy shared login/config lock; another login or config edit may be in progress, retry the command", timeout)
	}
	return fmt.Errorf("acquire shared login/config lock: %w", err)
}

func loginCredentialLockPaths() ([]string, error) {
	current, err := currentLoginOSUser()
	if err != nil {
		return nil, fmt.Errorf("identify OS user for login lock: %w", err)
	}
	if current == nil || strings.TrimSpace(current.Uid) == "" {
		return nil, fmt.Errorf("identify OS user for login lock: stable user ID is unavailable")
	}
	runtimeCandidate := ""
	if runtime.GOOS == "linux" {
		runtimeCandidate = filepath.Join("/run/user", current.Uid)
	}
	roots, err := loginCredentialSystemLockRoots(current, runtimeCandidate)
	if err != nil {
		return nil, fmt.Errorf("locate safe, stable login lock roots: %w", err)
	}
	return loginCredentialLockPathsFor(current, roots)
}

func loginCredentialLockPath() (string, error) {
	paths, err := loginCredentialLockPaths()
	if err != nil {
		return "", err
	}
	return paths[0], nil
}

func loginCredentialLockPathsFor(current *user.User, roots []string) ([]string, error) {
	paths := make([]string, 0, len(roots))
	blocked := make([]string, 0, len(roots))
	seen := make(map[string]struct{}, len(roots))
	for _, root := range roots {
		root = filepath.Clean(root)
		if _, ok := seen[root]; ok {
			continue
		}
		seen[root] = struct{}{}
		path, err := loginCredentialLockPathFor(current, root)
		if err != nil {
			blocked = append(blocked, fmt.Sprintf("%q: %v", root, err))
			continue
		}
		paths = append(paths, path)
	}
	if len(paths) != 0 {
		return paths, nil
	}
	return nil, fmt.Errorf("no safe login/config lock directory is available; blocked candidates: %s; ask an administrator to remove foreign-owned or symlink lock directories, repair a verified system lock root, or restore the verified Windows LocalAppData lock root; pc will not use TMPDIR, TMP, TEMP, or a config path", strings.Join(blocked, "; "))
}

func loginCredentialLockPathFor(current *user.User, rootDir string) (string, error) {
	if current == nil || strings.TrimSpace(current.Uid) == "" {
		return "", fmt.Errorf("identify OS user for login lock: stable user ID is unavailable")
	}
	if !filepath.IsAbs(rootDir) {
		return "", fmt.Errorf("locate absolute system lock directory for login lock")
	}
	// The UID (or platform user SID) isolates the lock within a shared system
	// temp root. Selected roots are stable across processes and independent of
	// caller-controlled TMPDIR and config overrides. Windows also includes a
	// verified LocalAppData root so elevated and non-elevated invocations share
	// a lock even when shared-temp security information is unreadable.
	lockDir := filepath.Join(rootDir, loginCredentialLockDirectoryName(current.Uid))
	if err := createLoginLockDirectory(lockDir, current.Uid); err != nil && !errors.Is(err, os.ErrExist) {
		return "", fmt.Errorf("create login lock directory %q: %w", lockDir, err)
	}
	info, err := os.Lstat(lockDir)
	if err != nil {
		return "", fmt.Errorf("inspect login lock directory %q: %w", lockDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", fmt.Errorf("login lock path %q is not a private directory", lockDir)
	}
	if err := loginCredentialLockDirectoryOwnerCheck(lockDir, info, current.Uid); err != nil {
		return "", fmt.Errorf("verify login lock directory owner for %q: %w", lockDir, err)
	}
	if err := secureLoginLockDirectory(lockDir, current.Uid); err != nil {
		return "", fmt.Errorf("secure login lock directory %q: %w", lockDir, err)
	}
	return filepath.Join(lockDir, "auth-login.lock"), nil
}

func selectLoginCredentialSystemLockRoots(candidates []string, verify func(string) error) ([]string, error) {
	roots := make([]string, 0, len(candidates))
	blocked := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if err := verify(candidate); err != nil {
			blocked = append(blocked, fmt.Sprintf("%q: %v", candidate, err))
			continue
		}
		roots = append(roots, filepath.Clean(candidate))
	}
	if len(roots) != 0 {
		return roots, nil
	}
	return nil, fmt.Errorf("no safe OS-owned shared temp root is available; blocked candidates: %s; ask an administrator to restore the root-owned shared-temp permissions or provide a safe system temp root", strings.Join(blocked, "; "))
}

func loginCredentialLockDirectoryName(userID string) string {
	userHash := sha256.Sum256([]byte(userID))
	return "pve-cli-auth-lock-" + hex.EncodeToString(userHash[:])
}
