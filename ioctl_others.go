//go:build !solaris

package socket

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// ioctl calls ioctl(2) directly, because golang.org/x/sys/unix has no
// wrapper which takes an arbitrary pointer argument.
func ioctl(fd int, req uint, arg unsafe.Pointer) error {
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(req),
		uintptr(arg),
	)
	if errno != 0 {
		return errno
	}

	return nil
}
