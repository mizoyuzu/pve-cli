//go:build aix || (solaris && !illumos)

package flock

import "testing"

func TestInodeKeyIncludesDevice(t *testing.T) {
	first := inodeKey{device: 1, inode: 42}
	second := inodeKey{device: 2, inode: 42}
	if first == second {
		t.Fatal("equal inode values on different devices shared a lock identity")
	}
	if first != (inodeKey{device: 1, inode: 42}) {
		t.Fatal("identical device/inode pairs did not share a lock identity")
	}
}
