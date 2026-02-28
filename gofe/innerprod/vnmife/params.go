package vnmife

import "math/big"

// Params represents configuration parameters for the verifiable noisy
// multi-input FE scheme (VN-MIFE). This mirrors noisy.OTPRFParams but
// extends it with commitment configuration.
type Params struct {
	NumClients int
	VecLen     int
	BoundX     *big.Int
	BoundY     *big.Int
	BoundN     *big.Int
	ModulusL   *big.Int
	Lambda     int
	ZetaBytes  int
	Counter    uint64

	CommitParams *CommitParams
}

// CommitParams holds public parameters for Pedersen commitments.
// G and H are generator encodings; H should be derived via Hash-to-Curve.
type CommitParams struct {
	G []byte
	H []byte
	// Order is the order of the commitment group (scalar field).
	Order *big.Int
	// DomainSep is the domain separation tag used to derive H.
	DomainSep []byte
}
