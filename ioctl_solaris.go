//go:build solaris

package socket

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// ioctl returns unix.ENOTSUP on illumos and Solaris, where
// golang.org/x/sys/unix calls system calls through libc and has neither
// SYS_IOCTL nor an ioctl wrapper which takes an arbitrary pointer argument.
func ioctl(_ int, _ uint, _ unsafe.Pointer) error {
	return unix.ENOTSUP
}
