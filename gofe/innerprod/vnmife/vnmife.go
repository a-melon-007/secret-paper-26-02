package vnmife

import "math/big"

// VNMIFE is a thin wrapper over OTPRF providing a clearer scheme name.
// It mirrors the DyNo API but supports commitments for verifiability.
type VNMIFE struct {
	OT *OTPRF
}

// New constructs a VN-MIFE instance.
func New(numclients, veclen int, boundX, boundY, boundN *big.Int) *VNMIFE {
	return &VNMIFE{OT: NewOTPRF(numclients, veclen, boundX, boundY, boundN)}
}
