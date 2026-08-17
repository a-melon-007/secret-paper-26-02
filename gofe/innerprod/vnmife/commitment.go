package vnmife

import (
	"crypto/sha512"
	"errors"
	"fmt"
	"log"
	"math/big"

	"github.com/gtank/ristretto255"
)

const DefaultCommitDomainSep = "vnmife-commit-v1"

// NewCommitParams derives commitment parameters. H is derived via
// Hash-to-Group from domainSep to avoid a trusted setup.
func NewCommitParams(domainSep []byte) (*CommitParams, error) {
	if len(domainSep) == 0 {
		return nil, errors.New("domain separation tag required")
	}

	var g ristretto255.Element
	g.Set(ristretto255.NewGeneratorElement())
	gBytes := g.Bytes()

	hBytes := hashToRistretto(domainSep)

	params := &CommitParams{
		G:         gBytes,
		H:         hBytes,
		Order:     ristretto255Order(),
		DomainSep: append([]byte(nil), domainSep...),
	}
	return params, nil
}

// NewDefaultCommitParams derives commitment parameters using the default
// domain separation tag.
func NewDefaultCommitParams() (*CommitParams, error) {
	return NewCommitParams([]byte(DefaultCommitDomainSep))
}

// CommitScalar creates a Pedersen commitment to a scalar m using randomness r.
func CommitScalar(params *CommitParams, m, r *big.Int) (*Commitment, error) {
	if params == nil {
		return nil, errors.New("commit params not set")
	}
	g, err := DecodeElem(params.G)
	if err != nil {
		return nil, err
	}
	h, err := DecodeElem(params.H)
	if err != nil {
		return nil, err
	}

	mScalar := ScalarFromBigMod(m, params.Order)
	rScalar := ScalarFromBigMod(r, params.Order)

	var gm, hr, sum ristretto255.Element
	gm.ScalarMult(mScalar, g)
	hr.ScalarMult(rScalar, h)
	sum.Add(&gm, &hr)

	return &Commitment{Bytes: sum.Bytes()}, nil
}

// AddCommitments adds multiple commitments (homomorphic addition).
func AddCommitments(params *CommitParams, commits []*Commitment) (*Commitment, error) {
	if params == nil {
		return nil, errors.New("commit params not set")
	}
	var acc ristretto255.Element
	acc.Set(ristretto255.NewIdentityElement())
	for _, c := range commits {
		if c == nil {
			continue
		}
		elem, err := DecodeElem(c.Bytes)
		if err != nil {
			return nil, err
		}
		acc.Add(&acc, elem)
	}
	return &Commitment{Bytes: acc.Bytes()}, nil
}

// ScaleCommitment multiplies a commitment by a scalar weight w.
func ScaleCommitment(params *CommitParams, com *Commitment, w *big.Int) (*Commitment, error) {
	if params == nil || com == nil {
		return nil, errors.New("commit params or commitment not set")
	}
	elem, err := DecodeElem(com.Bytes)
	if err != nil {
		return nil, err
	}
	wScalar := ScalarFromBigMod(w, params.Order)

	var out ristretto255.Element
	out.ScalarMult(wScalar, elem)
	return &Commitment{Bytes: out.Bytes()}, nil
}

// AddWeightedCommitments computes sum_i (w_i * C_i).
func AddWeightedCommitments(params *CommitParams, commits []*Commitment, weights []*big.Int) (*Commitment, error) {
	if params == nil {
		return nil, errors.New("commit params not set")
	}
	if len(commits) != len(weights) {
		return nil, errors.New("commitments and weights length mismatch")
	}
	var acc ristretto255.Element
	acc.Set(ristretto255.NewIdentityElement())
	for i, c := range commits {
		if c == nil {
			continue
		}
		elem, err := DecodeElem(c.Bytes)
		if err != nil {
			return nil, err
		}
		wScalar := ScalarFromBigMod(weights[i], params.Order)
		var tmp ristretto255.Element
		tmp.ScalarMult(wScalar, elem)
		acc.Add(&acc, &tmp)
	}
	return &Commitment{Bytes: acc.Bytes()}, nil
}

// VerifyOpen verifies that commitment opens to (m, r).
func VerifyOpen(params *CommitParams, com *Commitment, m, r *big.Int) (bool, error) {
	if params == nil || com == nil {
		return false, errors.New("commit params or commitment not set")
	}
	expected, err := CommitScalar(params, m, r)
	if err != nil {
		return false, err
	}
	if len(expected.Bytes) != len(com.Bytes) {
		return false, nil
	}
	for i := range expected.Bytes {
		if expected.Bytes[i] != com.Bytes[i] {
			return false, nil
		}
	}
	return true, nil
}

func DecodeElem(enc []byte) (*ristretto255.Element, error) {
	if len(enc) != 32 {
		return nil, errors.New("invalid commitment encoding length")
	}
	var elem ristretto255.Element
	if _, err := elem.SetCanonicalBytes(enc); err != nil {
		return nil, err
	}
	return &elem, nil
}

func DecodeCommit(c *Commitment) (*ristretto255.Element, error) {
	if c == nil || len(c.Bytes) != 32 {
		return nil, fmt.Errorf("invalid commitment encoding")
	}
	var elem ristretto255.Element
	if _, err := elem.SetCanonicalBytes(c.Bytes); err != nil {
		return nil, err
	}
	return &elem, nil
}

func DecodeCommitNoErr(c *Commitment) *ristretto255.Element {
	elem, err := DecodeCommit(c)
	if err != nil {
		log.Fatal(err)
	}
	return elem
}

func ScalarFromBigMod(x *big.Int, mod *big.Int) *ristretto255.Scalar {
	if x == nil {
		return new(ristretto255.Scalar).Zero()
	}
	v := new(big.Int).Set(x)
	if mod != nil {
		v.Mod(v, mod)
	}
	// ristretto255 expects little-endian bytes
	var b [32]byte
	xb := v.Bytes()
	if len(xb) > 32 {
		xb = xb[len(xb)-32:]
	}
	// convert big-endian to little-endian
	for i := 0; i < len(xb); i++ {
		b[i] = xb[len(xb)-1-i]
	}
	var s ristretto255.Scalar
	if _, err := s.SetCanonicalBytes(b[:]); err != nil {
		return new(ristretto255.Scalar).Zero()
	}
	return &s
}

func hashToRistretto(domain []byte) []byte {
	sum := sha512.Sum512(domain)
	var uniform [64]byte
	copy(uniform[:], sum[:])
	var e ristretto255.Element
	var _, _ = e.SetUniformBytes(uniform[:])
	return e.Bytes()
}

// ristretto255Order returns the prime order l of the Ristretto255 group:
//
//	l = 2^252 + 27742317777372353535851937790883648493
func ristretto255Order() *big.Int {
	return new(big.Int).SetBytes([]byte{
		0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x14, 0xde, 0xf9, 0xde, 0xa2, 0xf7, 0x9c, 0xd6,
		0x58, 0x12, 0x63, 0x1a, 0x5c, 0xf5, 0xd3, 0xed,
	})
}
