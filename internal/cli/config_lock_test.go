package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/gofrs/flock"
)

const (
	configLockWorkerEnv   = "PC_TEST_CONFIG_LOCK_WORKER"
	configLockPathEnv     = "PC_TEST_CONFIG_LOCK_PATH"
	configLockRootEnv     = "PC_TEST_CONFIG_LOCK_ROOT"
	configLockReadyLine   = "CONFIG_FILE_LOCK_ATTEMPTED"
	configLockBlockedLine = "CONFIG_FILE_LOCK_BLOCKED"
)

// Two processes with disjoint system-lock namespaces must still serialize
// read-modify-write operations when they share one config YAML file.
func TestConfigFileLockProtectsSharedYAMLAcrossDisjointSystemLocks(t *testing.T) {
	if os.Getenv(configLockWorkerEnv) == "1" {
		runConfigLockWorker(t)
		return
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := config.Save(path, &config.File{
		CurrentContext: "home",
		Contexts:       map[string]config.Context{"home": {Profile: "home"}},
		Profiles: map[string]config.Profile{"home": {
			Provider: "pve", Server: "https://pve.example:8006",
			Headers: config.Headers{"X-Keep": "keep", "X-Remove": "remove"},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	globalRootA, globalRootB := t.TempDir(), t.TempDir()
	globalA := filepath.Join(globalRootA, "auth-login.lock")
	globalB := filepath.Join(globalRootB, "auth-login.lock")
	if globalA == globalB {
		t.Fatal("test system-lock roots unexpectedly match")
	}
	previousLoader := loginCredentialLockPathsLoader
	loginCredentialLockPathsLoader = func() ([]string, error) { return []string{globalA}, nil }
	t.Cleanup(func() { loginCredentialLockPathsLoader = previousLoader })

	parentLoaded := make(chan struct{})
	releaseParent := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseParent) }) }
	parentDone := make(chan error, 1)
	parentJoined := false
	go func() {
		parentDone <- withLoginCredentialConfigLock(path, func() error {
			f, err := config.Load(path)
			if err != nil {
				return err
			}
			delete(f.Profiles["home"].Headers, "X-Remove")
			close(parentLoaded)
			<-releaseParent
			return config.Save(path, f)
		})
	}()

	var child *exec.Cmd
	var cancel context.CancelFunc
	childWaited := false
	childStarted := false
	childDone := make(chan error, 1)
	joinChild := func() error {
		if !childStarted || childWaited {
			return nil
		}
		cancel()
		err := <-childDone
		childWaited = true
		return err
	}
	defer func() {
		release()
		if childStarted && !childWaited {
			_ = joinChild()
		}
		if !parentJoined {
			<-parentDone
			parentJoined = true
		}
	}()
	select {
	case <-parentLoaded:
	case err := <-parentDone:
		parentJoined = true
		t.Fatalf("parent did not load the shared config under lock: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("parent did not enter its config transaction")
	}

	ctx, cancelChild := context.WithCancel(context.Background())
	cancel = cancelChild
	child = exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConfigFileLockProtectsSharedYAMLAcrossDisjointSystemLocks$")
	stdout, stdoutWriter := io.Pipe()
	child.Stdout = stdoutWriter
	var childStderr bytes.Buffer
	child.Stderr = &childStderr
	child.Env = configLockWorkerEnvironment(os.Environ(), path, globalRootB)
	if err := child.Start(); err != nil {
		_ = stdout.Close()
		_ = stdoutWriter.Close()
		t.Fatal(err)
	}
	childStarted = true
	go func() {
		err := child.Wait()
		_ = stdoutWriter.Close()
		childDone <- err
	}()
	ready := make(chan error, 1)
	blocked := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(stdout)
		line, err := reader.ReadString('\n')
		if err == nil && strings.TrimSpace(line) != configLockReadyLine {
			err = fmt.Errorf("unexpected child readiness line %q", line)
		}
		ready <- err
		if err != nil {
			_, _ = io.Copy(io.Discard, reader)
			return
		}
		line, err = reader.ReadString('\n')
		if err == nil && strings.TrimSpace(line) != configLockBlockedLine {
			err = fmt.Errorf("unexpected child lock result %q", line)
		}
		blocked <- err
		_, _ = io.Copy(io.Discard, reader)
	}()
	select {
	case err := <-ready:
		if err != nil {
			exitErr := joinChild()
			t.Fatalf("wait for child config-lock attempt: %v (exit %v, stderr %q)", err, exitErr, childStderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child did not attempt the shared config-file lock")
	}
	select {
	case err := <-blocked:
		if err != nil {
			exitErr := joinChild()
			t.Fatalf("wait for child config-lock contention: %v (exit %v, stderr %q)", err, exitErr, childStderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child did not report that the parent-held config lock blocked acquisition")
	}
	select {
	case err := <-childDone:
		childWaited = true
		t.Fatalf("config-lock worker exited before the parent released its lock: %v", err)
	case <-time.After(100 * time.Millisecond):
		// The worker reported an actual failed lock attempt and remains blocked.
	}

	release()
	select {
	case err := <-childDone:
		childWaited = true
		if err != nil {
			t.Fatalf("config-lock worker: %v (stderr %q)", err, childStderr.String())
		}
	case <-time.After(5 * time.Second):
		exitErr := joinChild()
		t.Fatalf("config-lock worker did not finish after parent released the lock (exit %v, stderr %q)", exitErr, childStderr.String())
	}
	parentErr := <-parentDone
	parentJoined = true
	if parentErr != nil {
		t.Fatalf("parent config edit: %v", parentErr)
	}

	f, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Profiles["home"].Headers["X-Remove"]; ok {
		t.Error("serialized config edits restored the removed header")
	}
	if got := f.Profiles["home"].Headers["X-Added"]; got != "added" {
		t.Errorf("child header edit = %q, want added", got)
	}
	if got := f.Profiles["home"].Headers["X-Keep"]; got != "keep" {
		t.Errorf("unmodified header = %q, want keep", got)
	}
}

func runConfigLockWorker(t *testing.T) {
	t.Helper()
	path := os.Getenv(configLockPathEnv)
	globalLock := filepath.Join(os.Getenv(configLockRootEnv), "auth-login.lock")
	loginCredentialLockPathsLoader = func() ([]string, error) { return []string{globalLock}, nil }
	configLockPath, err := loginConfigFileLockPath(path)
	if err != nil {
		t.Fatal(err)
	}
	originalTry := tryLoginCredentialFileLock
	var announced, blocked sync.Once
	tryLoginCredentialFileLock = func(ctx context.Context, lock *flock.Flock, retry time.Duration) (bool, error) {
		if lock.Path() == configLockPath {
			announced.Do(func() { fmt.Fprintln(os.Stdout, configLockReadyLine) })
			acquired, err := lock.TryLock()
			if !acquired {
				blocked.Do(func() { fmt.Fprintln(os.Stdout, configLockBlockedLine) })
			}
			return acquired, err
		}
		return originalTry(ctx, lock, retry)
	}
	if err := withLoginCredentialConfigLock(path, func() error {
		f, err := config.Load(path)
		if err != nil {
			return err
		}
		profile := f.Profiles["home"]
		if profile.Headers == nil {
			profile.Headers = config.Headers{}
		}
		profile.Headers["X-Added"] = "added"
		f.Profiles["home"] = profile
		return config.Save(path, f)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestLoginConfigFileLockPathResolvesSymlinkBeforeDotDot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation may require elevated privileges on Windows")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(base, "real")
	nestedDir := filepath.Join(realDir, "nested")
	if err := os.MkdirAll(nestedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(nestedDir, link); err != nil {
		t.Fatal(err)
	}
	configTarget := filepath.Join(realDir, "config.yaml")
	if err := config.Save(configTarget, &config.File{}); err != nil {
		t.Fatal(err)
	}
	aliasedPath := link + string(filepath.Separator) + ".." + string(filepath.Separator) + "config.yaml"
	lockPath, err := loginConfigFileLockPath(aliasedPath)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(realDir, ".config.yaml.pve-cli.lock")
	if lockPath != want {
		t.Fatalf("lock path = %q, want sibling lock %q for resolved config %q", lockPath, want, configTarget)
	}
	if err := config.Save(aliasedPath, &config.File{CurrentContext: "resolved"}); err != nil {
		t.Fatalf("save through symlink/.. config path: %v", err)
	}
	f, err := config.Load(configTarget)
	if err != nil {
		t.Fatal(err)
	}
	if f.CurrentContext != "resolved" {
		t.Errorf("writer resolved config to a different target: current_context = %q", f.CurrentContext)
	}
}

func TestLoginConfigFileLockPathSupportsNonexistentConfig(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "new", "config.yaml")
	lockPath, err := loginConfigFileLockPath(path)
	if err != nil {
		t.Fatalf("lock path for missing config: %v", err)
	}
	if want := filepath.Join(filepath.Dir(path), ".config.yaml.pve-cli.lock"); lockPath != want {
		t.Errorf("missing config lock path = %q, want %q", lockPath, want)
	}
	if err := config.Save(path, &config.File{CurrentContext: "initialized"}); err != nil {
		t.Fatalf("initialize config after lock path creation: %v", err)
	}
}

func configLockWorkerEnvironment(environment []string, path, globalRoot string) []string {
	overrides := map[string]string{
		configLockWorkerEnv: "1",
		configLockPathEnv:   path,
		configLockRootEnv:   globalRoot,
	}
	filtered := make([]string, 0, len(environment)+len(overrides))
	for _, entry := range environment {
		key, _, _ := strings.Cut(entry, "=")
		if _, replaced := overrides[key]; !replaced {
			filtered = append(filtered, entry)
		}
	}
	for key, value := range overrides {
		filtered = append(filtered, key+"="+value)
	}
	return filtered
}
