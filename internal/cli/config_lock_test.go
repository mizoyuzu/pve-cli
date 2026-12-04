package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ciroiriarte/pve-cli/internal/config"
	"github.com/gofrs/flock"
)

const (
	configLockWorkerEnv = "PC_TEST_CONFIG_LOCK_WORKER"
	configLockPathEnv   = "PC_TEST_CONFIG_LOCK_PATH"
	configLockRootEnv   = "PC_TEST_CONFIG_LOCK_ROOT"
	configLockReadyLine = "CONFIG_FILE_LOCK_ATTEMPTED"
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
	defer func() {
		release()
		if child != nil && !childWaited {
			cancel()
			_ = child.Wait()
			childWaited = true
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
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var childStderr bytes.Buffer
	child.Stderr = &childStderr
	child.Env = configLockWorkerEnvironment(os.Environ(), path, globalRootB)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err == nil && strings.TrimSpace(line) != configLockReadyLine {
			err = fmt.Errorf("unexpected child readiness line %q", line)
		}
		ready <- err
	}()
	select {
	case err := <-ready:
		if err != nil {
			t.Fatalf("wait for child config-lock attempt: %v (stderr %q)", err, childStderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child did not attempt the shared config-file lock")
	}

	release()
	if err := child.Wait(); err != nil {
		childWaited = true
		t.Fatalf("config-lock worker: %v (stderr %q)", err, childStderr.String())
	}
	childWaited = true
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
	var announced sync.Once
	tryLoginCredentialFileLock = func(ctx context.Context, lock *flock.Flock, retry time.Duration) (bool, error) {
		if lock.Path() == configLockPath {
			announced.Do(func() { fmt.Fprintln(os.Stdout, configLockReadyLine) })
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
