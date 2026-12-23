package main

import (
	"io/fs"
	"syscall"
)

// umask is the process umask, applied to restored directory modes like
// "tar --no-same-permissions" does (Chmod, unlike Mkdir, ignores it).
var umask = func() fs.FileMode {
	m := syscall.Umask(0)
	syscall.Umask(m)
	return fs.FileMode(m) // #nosec G115 -- a umask fits
}()
