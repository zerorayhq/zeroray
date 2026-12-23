//go:build !pkcs11

package main

import (
	"context"
	"errors"
	"io"
)

// runTokenInit needs the PKCS#11 binding (cgo, build tag pkcs11), which the
// control plane image builds with.
func runTokenInit(context.Context, []string, io.Reader, io.Writer, io.Writer) error {
	return errors.New("built without PKCS#11 support (build tag pkcs11)")
}
