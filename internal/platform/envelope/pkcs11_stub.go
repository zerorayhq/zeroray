//go:build !pkcs11

package envelope

// PKCS11Available reports whether this binary was built with PKCS#11 support.
const PKCS11Available = false

// NewPKCS11Provider always fails without the "pkcs11" build tag.
func NewPKCS11Provider(PKCS11Config) (ClosableKeyProvider, error) {
	return nil, ErrPKCS11NotBuilt
}
