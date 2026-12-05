package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAbsoluteLoginConfigPathResolvesRootedPathOnCurrentDrive(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	drive := filepath.VolumeName(cwd)
	if drive == "" {
		t.Fatalf("current directory %q has no Windows drive or share volume", cwd)
	}

	got, err := absoluteLoginConfigPath(`\foo`)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(drive+string(filepath.Separator), "foo")
	if got != want {
		t.Errorf(`absoluteLoginConfigPath(\foo) = %q, want current-drive root %q`, got, want)
	}
}

func TestAbsoluteLoginConfigPathPreservesDriveRelativePath(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	drive := filepath.VolumeName(cwd)
	if len(drive) != 2 || drive[1] != ':' {
		t.Skipf("drive-relative path semantics require a drive-letter checkout, got %q", cwd)
	}

	got, err := absoluteLoginConfigPath(drive + `relative\config.yaml`)
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(cwd, "relative", "config.yaml")
	if filepath.Clean(got) != filepath.Clean(want) {
		t.Errorf("drive-relative config path = %q, want %q", got, want)
	}
}
