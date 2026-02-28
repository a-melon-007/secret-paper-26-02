package vnmife

import "vn-mife/gofe/data"

// Commitment is a Pedersen commitment encoded as a single group element.
// Encoding is scheme-specific (e.g., 32 bytes for Ristretto).
type Commitment struct {
	Bytes []byte
}

// Ciphertext bundles the FE ciphertext with an optional commitment.
// Commitment may be nil if only the FE ciphertext is sent.
type Ciphertext struct {
	Ct  data.Vector
	Com *Commitment
}
