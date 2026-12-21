//go:build solaris

package sys

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// Ioctl returns unix.ENOTSUP on illumos and Solaris, where
// golang.org/x/sys/unix calls system calls through libc and has neither
// SYS_IOCTL nor an ioctl wrapper which takes an arbitrary pointer argument.
func Ioctl(_ int, _ uint, _ unsafe.Pointer) error {
	return unix.ENOTSUP
}
