package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofrs/flock"
	"github.com/spf13/cobra"

	"github.com/ciroiriarte/pve-cli/internal/config"
)

// completeDirective runs `pc __complete` and returns the suggestions and the
// `:N` directive line.
func completeDirective(t *testing.T, args ...string) ([]string, string) {
	t.Helper()
	out, err := runCLI(t, append([]string{"__complete"}, args...)...)
	if err != nil {
		t.Fatalf("__complete %v: %v", args, err)
	}
	var got []string
	dir := ""
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		switch {
		case strings.HasPrefix(l, ":"):
			dir = l
		case l != "":
			got = append(got, l)
		}
	}
	return got, dir
}

func TestCompletionCachePrunesOnlyWhenEveryDatasetExpired(t *testing.T) {
	cacheRoot := isolateCache(t)
	var hits int32
	srv := completionServer(t, &hits)
	settings := &config.Settings{Provider: "pve", Server: srv.URL, AuthType: "token", TokenID: "u@pam!c"}
	path := completionCachePath(settings)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	writeCache := func(entries map[string]compCacheEntry) {
		t.Helper()
		b, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCache(map[string]compCacheEntry{
		compGuests: {At: now.Add(-2 * completionCacheTTL), Items: []compEntry{{ID: "999", Name: "stale-guest", Kind: "qemu"}}},
		compTags:   {At: now, Items: []compEntry{{ID: "fresh-tag"}}},
	})

	pruneExpiredCompletionCacheFilesWithClock(filepath.Join(cacheRoot, "pve-cli"), func() time.Time { return now })
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("cache file with an unexpired sibling dataset was removed: %v", err)
	}
	if got := complete(t, withCreds(srv, "vm", "start", "we")...); !reflect.DeepEqual(got, []string{"web-01\tvmid 100"}) {
		t.Fatalf("expired guest dataset was not fetched: %q", got)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Errorf("expired dataset API requests = %d, want 1", got)
	}
	if _, ok := readCompCache(path)[compTags]; !ok {
		t.Error("writing the refreshed dataset discarded the unexpired sibling dataset")
	}

	expired := time.Now().Add(-2 * completionCacheTTL)
	writeCache(map[string]compCacheEntry{
		compGuests: {At: expired, Items: []compEntry{{ID: "100"}}},
		compTags:   {At: expired, Items: []compEntry{{ID: "old-tag"}}},
	})
	pruneExpiredCompletionCacheFilesWithClock(filepath.Join(cacheRoot, "pve-cli"), time.Now)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("fully expired cache file still exists (stat error %v)", err)
	}
}

func TestCompletionCachePruningIgnoresRelativeDirectories(t *testing.T) {
	dir := t.TempDir()
	workingDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	relativeDir, err := filepath.Rel(workingDir, absDir)
	if err != nil {
		if !strings.EqualFold(filepath.VolumeName(workingDir), filepath.VolumeName(absDir)) {
			t.Skipf("temporary directory is on a different volume: %v", err)
		}
		t.Fatalf("filepath.Rel on the same volume: %v", err)
	}
	if filepath.IsAbs(relativeDir) {
		t.Fatalf("relative path = %q, want relative", relativeDir)
	}
	path := filepath.Join(dir, "completion-expired.json")
	contents, err := json.Marshal(map[string]compCacheEntry{
		compGuests: {At: time.Now().Add(-2 * completionCacheTTL)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	pruneExpiredCompletionCacheFilesWithClock(relativeDir, time.Now)
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("relative cache directory was pruned: %v", err)
	}
}

func TestCompletionCacheOperationsSkipOtherProcessLock(t *testing.T) {
	for _, mode := range []string{"write", "prune"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			now := time.Now().Truncate(time.Second)
			target := filepath.Join(dir, "completion-process.json")
			if mode == "prune" {
				target = filepath.Join(dir, "completion-expired.json")
				writeExpiredCompletionFile(t, target, now)
			}
			lock := flock.New(filepath.Join(dir, completionCacheLockName), flock.SetFlag(loginCredentialLockFileFlags()))
			if err := lock.Lock(); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCompletionCacheProcessHelper$")
			cmd.Env = completionProcessEnv(mode, dir, now)
			var stdout, stderr strings.Builder
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Start(); err != nil {
				_ = lock.Unlock()
				t.Fatal(err)
			}
			contendedPath := filepath.Join(dir, "child-contended")
			donePath := filepath.Join(dir, "child-done")
			deadline := time.Now().Add(3 * time.Second)
			for {
				if _, err := os.Stat(contendedPath); err == nil {
					break
				}
				if _, err := os.Stat(donePath); err == nil {
					_ = lock.Unlock()
					_ = cmd.Wait()
					t.Fatalf("child finished without observing lock contention\nstdout: %s\nstderr: %s", stdout.String(), stderr.String())
				}
				if time.Now().After(deadline) {
					_ = lock.Unlock()
					_ = cmd.Wait()
					t.Fatalf("child did not observe lock contention\nstdout: %s\nstderr: %s", stdout.String(), stderr.String())
				}
				time.Sleep(5 * time.Millisecond)
			}
			// Contention is best-effort: the child skips this cache operation
			// rather than waiting and delaying the live completion request.
			for {
				if _, err := os.Stat(donePath); err == nil {
					break
				}
				if time.Now().After(deadline) {
					_ = lock.Unlock()
					_ = cmd.Wait()
					t.Fatalf("child did not finish while the cache lock was held\nstdout: %s\nstderr: %s", stdout.String(), stderr.String())
				}
				time.Sleep(5 * time.Millisecond)
			}
			_, doneErr := os.Stat(donePath)
			_, targetErr := os.Stat(target)
			if err := lock.Unlock(); err != nil {
				t.Fatal(err)
			}
			if waitErr := cmd.Wait(); waitErr != nil {
				t.Fatalf("child cache operation: %v\nstdout: %s\nstderr: %s", waitErr, stdout.String(), stderr.String())
			}
			if doneErr != nil || (mode == "write" && !os.IsNotExist(targetErr)) || (mode == "prune" && targetErr != nil) {
				t.Fatalf("child changed cache while parent held the lock (done stat: %v, target stat: %v)", doneErr, targetErr)
			}
		})
	}
}

func TestLiveCompletionReturnsSuggestionsWhenCacheLockIsContended(t *testing.T) {
	isolateCache(t)
	var hits int32
	srv := completionServer(t, &hits)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", configPath)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Setenv("PVE_CLI_INSECURE", "")
	t.Setenv("PVE_CLI_TLS_FINGERPRINT", "")
	t.Setenv("PC_TEST_COMPLETION_SECRET", "secret")
	if err := config.Save(configPath, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{"home": {
			Provider: "pve", Server: srv.URL,
			Auth: config.AuthConfig{Type: "token", TokenID: "u@pam!c", SecretRef: "env:PC_TEST_COMPLETION_SECRET"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	f, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := config.Resolve(f, config.Overrides{Secret: "-", Warn: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	path := completionCachePath(settings)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	lock := flock.New(filepath.Join(dir, completionCacheLockName), flock.SetFlag(loginCredentialLockFileFlags()))
	if err := lock.Lock(); err != nil {
		t.Fatal(err)
	}
	defer lock.Unlock()

	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	result, err := loadCompletion(ctx, config.Overrides{}, compGuests)
	if err != nil {
		t.Fatalf("live completion with contended cache: %v", err)
	}
	if len(result.items) == 0 || atomic.LoadInt32(&hits) == 0 {
		t.Fatalf("contended cache suppressed live suggestions: items=%#v requests=%d", result.items, hits)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Errorf("contended best-effort cache operations delayed live completion by %v", elapsed)
	}
	if cached := readCompCache(path)[compGuests]; len(cached.Items) != 0 {
		t.Errorf("completion published into a cache with a contended lock: %#v", cached)
	}
}

func TestCompletionCacheWriteSkipsBusyProcessMutex(t *testing.T) {
	root := isolateCache(t)
	dir := filepath.Join(root, "pve-cli")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "completion-busy.json")
	completionCacheMu.Lock()
	done := make(chan struct{})
	go func() {
		writeCompCache(path, compNodes, []compEntry{{ID: "node"}})
		close(done)
	}()
	select {
	case <-done:
		completionCacheMu.Unlock()
	case <-time.After(250 * time.Millisecond):
		completionCacheMu.Unlock()
		<-done
		t.Fatal("completion cache write waited for a busy process mutex")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("cache write published despite process-lock contention: %v", err)
	}
}

func TestCompletionCachePruneThrottlePersistsAcrossProcesses(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	first := filepath.Join(dir, "completion-first.json")
	writeExpiredCompletionFile(t, first, now)
	runCompletionCacheProcess(t, "prune", dir, now)
	if _, err := os.Stat(first); !os.IsNotExist(err) {
		t.Fatalf("first process did not prune expired file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, completionPruneStampName)); err != nil {
		t.Fatalf("persistent prune stamp was not written: %v", err)
	}

	second := filepath.Join(dir, "completion-second.json")
	writeExpiredCompletionFile(t, second, now)
	// This is a fresh test-binary process with no in-memory throttle state.
	runCompletionCacheProcess(t, "prune", dir, now.Add(completionPruneInterval/2))
	if _, err := os.Stat(second); err != nil {
		t.Fatalf("second process ignored persisted prune throttle: %v", err)
	}

	third := filepath.Join(dir, "completion-third.json")
	writeExpiredCompletionFile(t, third, now)
	runCompletionCacheProcess(t, "prune", dir, now.Add(completionPruneInterval+time.Second))
	if _, err := os.Stat(third); !os.IsNotExist(err) {
		t.Fatalf("pruning did not resume after the persisted interval: %v", err)
	}
}

func TestCompletionPruneStampAtomicReplacePreservesPreviousOnFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	lock, ok := lockCompletionCache(dir)
	if !ok {
		t.Fatal("could not acquire completion publication lock")
	}
	defer lock.Unlock()
	previous := time.Unix(1_700_000_000, 123)
	if !writeCompletionPruneStamp(dir, previous, "completion-old.json") {
		t.Fatal("could not write initial prune stamp")
	}
	path := filepath.Join(dir, completionPruneStampName)
	previousBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	originalRename := renameCompletionPruneStamp
	renameCompletionPruneStamp = func(string, string) error { return errors.New("simulated interrupted publication") }
	t.Cleanup(func() { renameCompletionPruneStamp = originalRename })
	if writeCompletionPruneStamp(dir, previous.Add(time.Hour), "completion-new.json") {
		t.Fatal("stamp publication unexpectedly succeeded")
	}
	gotBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != string(previousBytes) {
		t.Errorf("failed publication changed prior stamp: got %s, want %s", gotBytes, previousBytes)
	}
	if gotTime, gotCursor, valid := readCompletionPruneStamp(dir); !valid || !gotTime.Equal(previous) || gotCursor != "completion-old.json" {
		t.Errorf("prior stamp after failed publication = (%v, %q, %t)", gotTime, gotCursor, valid)
	}
}

func TestCompletionPruneClockIsReadAfterPublicationLock(t *testing.T) {
	for _, mode := range []string{"prune", "throttled"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			locked := false
			originalTry := tryCompletionCacheLock
			tryCompletionCacheLock = func(lock *flock.Flock) (bool, error) {
				acquired, err := originalTry(lock)
				if acquired {
					locked = true
				}
				return acquired, err
			}
			t.Cleanup(func() { tryCompletionCacheLock = originalTry })
			clockCalled := false
			clock := func() time.Time {
				clockCalled = true
				if !locked {
					t.Error("prune clock was read before acquiring the publication lock")
				}
				return time.Now()
			}
			if mode == "prune" {
				pruneExpiredCompletionCacheFilesWithClock(dir, clock)
			} else {
				maybePruneExpiredCompletionCacheFilesWithClock(dir, clock)
			}
			if !clockCalled {
				t.Error("prune clock was not read")
			}
		})
	}
}

func TestCompletionCachePruneCursorReachesFilesPastFreshBatch(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	fresh, err := json.Marshal(map[string]compCacheEntry{
		compGuests: {At: now, Items: []compEntry{{ID: "fresh"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxCompletionPruneFiles; i++ {
		suffix := strconv.Itoa(i)
		if len(suffix) < 2 {
			suffix = "0" + suffix
		}
		path := filepath.Join(dir, "completion-"+suffix+".json")
		if err := os.WriteFile(path, fresh, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	expired := filepath.Join(dir, "completion-zz.json")
	writeExpiredCompletionFile(t, expired, now)

	maybePruneExpiredCompletionCacheFilesWithClock(dir, func() time.Time { return now })
	if _, err := os.Stat(expired); err != nil {
		t.Fatalf("first bounded batch unexpectedly visited late file: %v", err)
	}
	maybePruneExpiredCompletionCacheFilesWithClock(dir, func() time.Time { return now.Add(completionPruneInterval + time.Second) })
	if _, err := os.Stat(expired); !os.IsNotExist(err) {
		t.Fatalf("prune cursor starved the expired file after fresh entries: %v", err)
	}
}

func TestCompletionCachePruneCursorAdvancesPastFreshBatch(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	writeFresh := func(path string, at time.Time) {
		t.Helper()
		contents, err := json.Marshal(map[string]compCacheEntry{
			compGuests: {At: at, Items: []compEntry{{ID: "fresh"}}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var earlyPaths []string
	for i := 0; i < maxCompletionPruneFiles; i++ {
		path := filepath.Join(dir, "completion-"+strconv.Itoa(1000+i)+".json")
		writeFresh(path, now)
		earlyPaths = append(earlyPaths, path)
	}
	expired := filepath.Join(dir, "completion-zzzz.json")
	writeExpiredCompletionFile(t, expired, now)

	maybePruneExpiredCompletionCacheFilesWithClock(dir, func() time.Time { return now })
	if _, err := os.Stat(expired); err != nil {
		t.Fatalf("first bounded batch unexpectedly reached the later file: %v", err)
	}

	secondSweep := now.Add(completionPruneInterval + time.Second)
	for _, path := range earlyPaths {
		writeFresh(path, secondSweep.Add(-time.Second))
	}
	maybePruneExpiredCompletionCacheFilesWithClock(dir, func() time.Time { return secondSweep })
	if _, err := os.Stat(expired); !os.IsNotExist(err) {
		t.Fatalf("prune cursor was starved by the refreshed first batch: %v", err)
	}
}

func writeExpiredCompletionFile(t *testing.T, path string, now time.Time) {
	t.Helper()
	contents, err := json.Marshal(map[string]compCacheEntry{
		compGuests: {At: now.Add(-2 * completionCacheTTL)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatal(err)
	}
}

const completionProcessModeEnv = "PC_TEST_COMPLETION_PROCESS_MODE"
const completionProcessDirEnv = "PC_TEST_COMPLETION_PROCESS_DIR"
const completionProcessNowEnv = "PC_TEST_COMPLETION_PROCESS_NOW"

func completionProcessEnv(mode, dir string, now time.Time) []string {
	env := make([]string, 0, len(os.Environ())+3)
	for _, item := range os.Environ() {
		if strings.HasPrefix(item, completionProcessModeEnv+"=") || strings.HasPrefix(item, completionProcessDirEnv+"=") || strings.HasPrefix(item, completionProcessNowEnv+"=") {
			continue
		}
		env = append(env, item)
	}
	env = append(env, completionProcessModeEnv+"="+mode, completionProcessDirEnv+"="+dir, completionProcessNowEnv+"="+strconv.FormatInt(now.UnixNano(), 10))
	return env
}

func runCompletionCacheProcess(t *testing.T, mode, dir string, now time.Time) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCompletionCacheProcessHelper$")
	cmd.Env = completionProcessEnv(mode, dir, now)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("completion cache child (%s): %v\n%s", mode, err, output)
	}
}

func TestCompletionCacheProcessHelper(t *testing.T) {
	mode := os.Getenv(completionProcessModeEnv)
	if mode == "" {
		return
	}
	dir := os.Getenv(completionProcessDirEnv)
	originalTry := tryCompletionCacheLock
	tryCompletionCacheLock = func(lock *flock.Flock) (bool, error) {
		locked, err := originalTry(lock)
		if !locked && err == nil {
			_ = os.WriteFile(filepath.Join(dir, "child-contended"), nil, 0o600)
		}
		return locked, err
	}
	switch mode {
	case "write":
		writeCompCache(filepath.Join(dir, "completion-process.json"), compNodes, []compEntry{{ID: "node"}})
	case "prune":
		nanos, err := strconv.ParseInt(os.Getenv(completionProcessNowEnv), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		maybePruneExpiredCompletionCacheFilesWithClock(dir, func() time.Time { return time.Unix(0, nanos) })
	default:
		t.Fatalf("unknown completion helper mode %q", mode)
	}
	if err := os.WriteFile(filepath.Join(dir, "child-done"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCompletionFreshCacheHitSkipsDirectoryPruning(t *testing.T) {
	cacheRoot := isolateCache(t)
	srv := completionServer(t, nil)
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("PVE_CLI_CONFIG", configPath)
	t.Setenv("PC_TEST_COMPLETION_SECRET", "secret")
	if err := config.Save(configPath, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{"home": {
			Provider: "pve", Server: srv.URL,
			Auth: config.AuthConfig{Type: "token", TokenID: "u@pam!c", SecretRef: "env:PC_TEST_COMPLETION_SECRET"},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	f, err := config.Load(configPath)
	if err != nil {
		t.Fatal(err)
	}
	settings, err := config.Resolve(f, config.Overrides{Secret: "-", Warn: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	requestedPath := completionCachePath(settings)
	if err := os.MkdirAll(filepath.Dir(requestedPath), 0o700); err != nil {
		t.Fatal(err)
	}
	fresh, err := json.Marshal(map[string]compCacheEntry{
		compGuests: {At: time.Now(), Items: []compEntry{{ID: "100", Name: "cached"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(requestedPath, fresh, 0o600); err != nil {
		t.Fatal(err)
	}
	stalePath := filepath.Join(filepath.Dir(requestedPath), "completion-stale.json")
	stale, err := json.Marshal(map[string]compCacheEntry{
		compGuests: {At: time.Now().Add(-2 * completionCacheTTL), Items: []compEntry{{ID: "999"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stalePath, stale, 0o600); err != nil {
		t.Fatal(err)
	}

	result, err := loadCompletion(context.Background(), config.Overrides{}, compGuests)
	if err != nil {
		t.Fatalf("load fresh completion cache: %v", err)
	}
	if len(result.items) != 1 || result.items[0].Name != "cached" {
		t.Errorf("fresh cache result = %#v, want cached item", result.items)
	}
	if _, err := os.Stat(stalePath); err != nil {
		t.Errorf("fresh requested cache hit ran a directory sweep: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cacheRoot, "pve-cli")); err != nil {
		t.Errorf("cache directory missing: %v", err)
	}
}

// Slots the live completer doesn't own keep cobra's default (file) completion.
func TestCompleteUnownedSlotKeepsFileCompletion(t *testing.T) {
	isolateCache(t)
	srv := completionServer(t, nil)
	if _, dir := completeDirective(t, withCreds(srv, "storage", "content", "upload", "local", "")...); dir != ":0" {
		t.Errorf("upload <file> directive = %s, want :0 (file completion)", dir)
	}
	got, dir := completeDirective(t, withCreds(srv, "storage", "content", "upload", "")...)
	if dir != ":4" || !reflect.DeepEqual(got, []string{"ceph-rbd\trbd", "local\tdir"}) {
		t.Errorf("upload <storage> = %q %s", got, dir)
	}
}

// Flags declared with PersistentFlags() on a group get completion too.
func TestCompletePersistentFlags(t *testing.T) {
	isolateCache(t)
	srv := completionServer(t, nil)
	for _, args := range [][]string{
		{"vm", "snapshot", "list", "--node", ""},
		{"vm", "tag", "list", "--node", ""},
		{"firewall", "rules", "--node", ""},
		{"ceph", "osd", "list", "--node", ""},
	} {
		if got := complete(t, withCreds(srv, args...)...); !reflect.DeepEqual(got, []string{"pve-01"}) {
			t.Errorf("__complete %v = %q, want [pve-01]", args, got)
		}
	}
	got := complete(t, withCreds(srv, "firewall", "rules", "--vmid", "")...)
	if len(got) == 0 || got[0] != "100\tweb-01" {
		t.Errorf("firewall --vmid completion = %q", got)
	}
}

// The context's pinned remote scopes PDM guest suggestions like resolveGuest;
// an explicit --remote wins.
func TestCompletePDMContextRemote(t *testing.T) {
	isolateCache(t)
	srv := pdmServer(t)
	defer srv.Close()
	writeConfig(t, `current_context: west
contexts:
  west: {profile: pdm1, remote: dc-west}
profiles:
  pdm1:
    provider: pdm
    server: `+srv.URL+`
    auth: {type: token, token_id: "root@pam!cli", secret_ref: "env:PDM_TEST_SECRET"}
`)
	t.Setenv("PDM_TEST_SECRET", "secret")
	if got, want := complete(t, "guest", "start", ""), []string{"200\tct1 @dc-west", "ct1\tvmid 200"}; !reflect.DeepEqual(got, want) {
		t.Errorf("context remote: got %q, want %q", got, want)
	}
	if got, want := complete(t, "guest", "start", "--remote", "dc-east", ""), []string{"100\tweb @dc-east", "web\tvmid 100"}; !reflect.DeepEqual(got, want) {
		t.Errorf("--remote override: got %q, want %q", got, want)
	}
}

// A secret lookup that blocks (a keyring stuck on D-Bus) is inside the budget,
// and the cache key never touches the secret.
func TestCompleteBlockedSecretWithinBudget(t *testing.T) {
	isolateCache(t)
	t.Setenv("PVE_CLI_COMPLETION_TIMEOUT", "200ms")
	release, done := make(chan struct{}), make(chan struct{})
	var keyCalls int32
	orig := completionResolve
	completionResolve = func(f *config.File, ov config.Overrides) (*config.Settings, error) {
		if ov.Secret == "-" {
			atomic.AddInt32(&keyCalls, 1)
			return orig(f, ov)
		}
		<-release // simulated stuck keyring
		close(done)
		return orig(f, ov)
	}
	t.Cleanup(func() {
		close(release)
		<-done
		completionResolve = orig
	})
	start := time.Now()
	got := complete(t, "--server", "https://127.0.0.1:1", "--token-id", "u@pam!c",
		"--token-secret-ref", "keyring://svc/key", "vm", "start", "")
	if el := time.Since(start); el > completionSlack(t) {
		t.Errorf("blocked secret lookup took %v; want ~timeout", el)
	}
	if len(got) != 0 {
		t.Errorf("want no suggestions, got %q", got)
	}
	if atomic.LoadInt32(&keyCalls) != 1 {
		t.Errorf("cache-key resolution must use the placeholder secret")
	}
}

func fingerprintOf(srv *httptest.Server) string {
	sum := sha256.Sum256(srv.Certificate().Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return "sha256:" + strings.Join(parts, ":")
}

// Completion never prints: not --debug lines, not the insecure warning, not a
// plaintext-secret or PDM inventory warning. It also never mutates process
// state (os.Stderr, the app's debug flag), and an insecure backend is never
// contacted (it would send credentials without the §4 warning).
func TestCompleteNeverPrints(t *testing.T) {
	isolateCache(t)
	t.Setenv("PVE_CLI_INSECURE", "")
	t.Setenv("PVE_CLI_TLS_FINGERPRINT", "")
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Write([]byte(`{"data":[{"type":"qemu","vmid":100,"name":"web-01","node":"pve-01"}]}`))
	})
	tlsSrv := httptest.NewTLSServer(mux)
	defer tlsSrv.Close()

	pdm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":[
			{"remote":"dc-east","resources":[{"type":"pve-qemu","vmid":100,"name":"web","node":"n1"}]},
			{"remote":"dc-down","error":"connection refused","resources":[]}]}`))
	}))
	defer pdm.Close()

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	creds := []string{"--token-id", "u@pam!c", "--token-secret-ref", "env:PC_TEST_SECRET"}
	t.Setenv("PC_TEST_SECRET", "secret")

	insecure, _ := completeDirective(t, append([]string{"--server", tlsSrv.URL, "--insecure", "--debug"}, append(creds, "vm", "start", "")...)...)
	pinned, _ := completeDirective(t, append([]string{"--server", tlsSrv.URL, "--tls-fingerprint", fingerprintOf(tlsSrv), "--debug"}, append(creds, "vm", "start", "")...)...)
	pdmGot, _ := completeDirective(t, append([]string{"--server", pdm.URL, "--provider", "pdm", "--debug"}, append(creds, "guest", "start", "")...)...)

	// Plaintext secret in config warns on stderr during normal runs.
	writeConfig(t, "current_context: c\ncontexts:\n  c: {profile: p}\nprofiles:\n  p:\n    server: "+tlsSrv.URL+
		"\n    tls: {fingerprint: \""+fingerprintOf(tlsSrv)+"\"}\n    auth: {type: token, token_id: \"u@pam!c\", secret: plain}\n")
	isolateCache(t)
	cfgGot, _ := completeDirective(t, "vm", "start", "")

	stillW := os.Stderr == w
	os.Stderr = orig
	w.Close()
	errOut, _ := io.ReadAll(r)

	if !stillW {
		t.Error("completion replaced os.Stderr")
	}
	var leaked []string
	for _, l := range strings.Split(strings.TrimSpace(string(errOut)), "\n") {
		if l != "" && !strings.HasPrefix(l, "Completion ended with directive:") { // cobra's own line
			leaked = append(leaked, l)
		}
	}
	if len(leaked) > 0 {
		t.Errorf("completion wrote to stderr: %q", leaked)
	}
	if len(insecure) != 0 {
		t.Errorf("insecure backend must yield no suggestions, got %q", insecure)
	}
	if n := atomic.LoadInt32(&hits); n != 2 {
		t.Errorf("TLS server requests = %d, want 2 (pinned + config; the insecure run must not connect)", n)
	}
	if len(pinned) == 0 || len(cfgGot) == 0 || len(pdmGot) == 0 {
		t.Errorf("expected suggestions: pinned=%q config=%q pdm=%q", pinned, cfgGot, pdmGot)
	}

	// The app's own state is untouched (no debug override, no cached provider).
	srv := completionServer(t, nil)
	a := &app{debug: true, server: srv.URL, tokenID: "u@pam!c", secret: "s"}
	if res := a.completionData(&cobra.Command{}, compGuests); len(res.items) == 0 {
		t.Error("direct completionData returned nothing")
	}
	if !a.debug || a.prov != nil {
		t.Errorf("completion mutated app state: debug=%v prov=%v", a.debug, a.prov)
	}
}

// A symlinked cache file is never trusted, even when it points at a 0600 file
// of ours, and the write replaces the link rather than writing through it.
// Portable; the POSIX mode/ownership cases live in completion_unix_test.go.
func TestCompleteSymlinkedCacheIgnored(t *testing.T) {
	cacheDir := isolateCache(t)
	var hits int32
	srv := completionServer(t, &hits)
	s, err := config.Resolve(&config.File{}, config.Overrides{Server: srv.URL, TokenID: "u@pam!c", Secret: "-"})
	if err != nil {
		t.Fatal(err)
	}
	path := completionCachePath(s)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(cacheDir, "elsewhere.json")
	if err := os.WriteFile(target, []byte(poisonCache()), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if got := complete(t, withCreds(srv, "vm", "start", "")...); len(got) == 0 || strings.Contains(strings.Join(got, " "), "evil") {
		t.Errorf("symlinked cache file trusted: %q", got)
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Errorf("resource requests = %d, want 1 (symlinked cache ignored)", n)
	}
	if b, _ := os.ReadFile(target); string(b) != poisonCache() {
		t.Error("symlink target was written through")
	}
}

func TestCompletionCacheIsPartitionedByHeaderRoute(t *testing.T) {
	isolateCache(t)
	t.Setenv("PVE_CLI_PROFILE", "")
	t.Setenv("PVE_CLI_CONTEXT", "")
	t.Setenv("PVE_CLI_SERVER", "")
	t.Setenv("PVE_CLI_HEADERS", "")
	t.Setenv("PVE_CLI_INSECURE", "")
	t.Setenv("PVE_CLI_TLS_FINGERPRINT", "")
	t.Setenv("PVE_CLI_TOKEN_ID", "")
	t.Setenv("PC_TEST_COMPLETION_TOKEN", "route-cache-token")
	t.Setenv("PVE_CLI_CONFIG", filepath.Join(t.TempDir(), "config.yaml"))

	var requests atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		name := "alpha-guest"
		if r.Header.Get("X-Project") == "beta" {
			name = "beta-guest"
		}
		_, _ = w.Write([]byte(`{"data":[{"type":"qemu","vmid":100,"name":"` + name + `","node":"pve-01"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	path := config.DefaultPath()
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{"home": {
			Provider: "pve", Server: srv.URL,
			Auth:    config.AuthConfig{Type: "token", TokenID: "u@pam!completion", SecretRef: "env:PC_TEST_COMPLETION_TOKEN"},
			Headers: config.Headers{"X-Project": "alpha"},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	load := func() compResult {
		t.Helper()
		result, err := loadCompletion(context.Background(), config.Overrides{}, compGuests)
		if err != nil {
			t.Fatalf("load completion: %v", err)
		}
		return result
	}
	if got := load().items; len(got) != 1 || got[0].Name != "alpha-guest" {
		t.Fatalf("route alpha suggestions = %#v", got)
	}
	if got := load().items; len(got) != 1 || got[0].Name != "alpha-guest" {
		t.Fatalf("same-route cached suggestions = %#v", got)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("same route made %d API requests, want one (second read should hit cache)", got)
	}

	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	profile := f.Profiles["home"]
	profile.Headers = config.Headers{"X-Project": "beta"}
	f.Profiles["home"] = profile
	if err := config.Save(path, f); err != nil {
		t.Fatal(err)
	}
	if got := load().items; len(got) != 1 || got[0].Name != "beta-guest" {
		t.Fatalf("route beta suggestions = %#v, want a fresh beta result", got)
	}
	if got := requests.Load(); got != 2 {
		t.Errorf("different route made %d API requests, want a fresh request", got)
	}

	settingsA := &config.Settings{Provider: "pve", Server: srv.URL, AuthType: "token", TokenID: "u@pam!completion", Headers: config.Headers{"X-Project": "alpha"}}
	settingsB := *settingsA
	settingsB.Headers = config.Headers{"X-Project": "beta"}
	pathA := completionCachePath(settingsA)
	pathB := completionCachePath(&settingsB)
	if pathA == pathB {
		t.Fatal("different header routes share a completion cache path")
	}
	if strings.Contains(pathA, "alpha") || strings.Contains(pathA, "beta") || strings.Contains(pathB, "alpha") || strings.Contains(pathB, "beta") {
		t.Errorf("cache paths expose header values: %q %q", pathA, pathB)
	}
}

// poisonCache is a fresh, well-formed cache payload with a fake guest.
func poisonCache() string {
	return `{"guests":{"at":"` + time.Now().Add(-time.Second).Truncate(time.Second).Format(time.RFC3339) + `","items":[{"id":"666","name":"evil","kind":"qemu"}]}}`
}
