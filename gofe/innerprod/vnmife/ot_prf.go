package vnmife

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sync"

	"vn-mife/gofe/data"
)

var rejsampling bool

const (
	prfDomainFE     = "vnmife-fe"
	prfDomainCommit = "vnmife-commit"
)

// OTPRF represents the One-Time PRF based core used in DyNo.
// VN-MIFE extends it with commitment generation for verifiability.
type OTPRF struct {
	Params *Params
}

// NewOTPRF configures a new instance of the scheme (mirrors noisy.NewOTPRF).
func NewOTPRF(numclients, veclen int, boundX, boundY, boundN *big.Int) *OTPRF {
	b := new(big.Int).Add(new(big.Int).Mul(boundX, new(big.Int).Mul(boundY, big.NewInt((int64)(numclients)*(int64)(veclen)))), new(big.Int).Add(big.NewInt(1), boundN))
	b.Mul(b, big.NewInt(4))

	x := int(math.Ceil(float64(b.BitLen()) / 8.0)) // for bytes
	mod := new(big.Int).Exp(big.NewInt(2), big.NewInt(int64(8*x)), nil)

	params := &Params{
		NumClients: numclients,
		VecLen:     veclen,
		ModulusL:   mod,
		BoundX:     boundX,
		BoundY:     boundY,
		BoundN:     boundN,
		ZetaBytes:  int(x),
		Counter:    0,
	}
	return &OTPRF{Params: params}
}

// NewOTPRFFromParams rebuilds the scheme from existing params.
func NewOTPRFFromParams(params *Params) *OTPRF {
	return &OTPRF{Params: params}
}

func (sm *OTPRF) GetParams() *Params {
	return sm.Params
}

// GenerateKeys generates master secret keys (one per client).
func (sm *OTPRF) GenerateKeys() [][]byte {
	msk := make([][]byte, sm.Params.NumClients)
	for i := 0; i < sm.Params.NumClients; i++ {
		msk[i] = make([]byte, 32)
		rand.Read(msk[i])
	}
	return msk
}

// ReturnZeta returns the PRF stream expansion as a vector (mirrors noisy.ReturnZeta).
func (sm *OTPRF) ReturnZeta(label []byte, secKey []byte, counter uint64) (data.Vector, error) {
	zeta := make(data.Vector, sm.Params.VecLen)

	stream, err := feStream(secKey, label, resolveCounter(sm.Params, counter))
	if err != nil {
		return nil, err
	}

	for j := 0; j < sm.Params.VecLen; {
		ks := make([]byte, sm.Params.ZetaBytes)
		stream.XORKeyStream(ks, ks)

		z := new(big.Int).SetBytes(ks)
		if !rejsampling || z.Cmp(sm.Params.ModulusL) <= 0 {
			zeta[j] = new(big.Int).Set(z)
			j++
		}
	}

	return zeta, nil
}

// Encrypt encrypts a vector x (mirrors noisy.Encrypt).
func (sm *OTPRF) Encrypt(x data.Vector, label []byte, secKey []byte, counter uint64) (data.Vector, error) {
	ct := make(data.Vector, sm.Params.VecLen)

	stream, err := feStream(secKey, label, resolveCounter(sm.Params, counter))
	if err != nil {
		return nil, err
	}

	for j := 0; j < sm.Params.VecLen; {
		ks := make([]byte, sm.Params.ZetaBytes)
		stream.XORKeyStream(ks, ks)

		zeta := new(big.Int).SetBytes(ks)
		if !rejsampling || zeta.Cmp(sm.Params.ModulusL) <= 0 {
			ct[j] = new(big.Int).Add(x[j], zeta)
			j++
		}
	}

	ct.Mod(sm.Params.ModulusL)
	return ct, nil
}

// DeriveSubkey derives a domain-separated subkey from a base key using
// an AES-OFB style PRF stream. This keeps the PRF "AES-OFB-like" while
// producing independent keys for FE and commitment blinding.
func DeriveSubkey(baseKey []byte, domain []byte, counter uint64) ([]byte, error) {
	return prfStreamBytes(baseKey, domain, counter, 32)
}

// PRFScalarCommit derives a scalar r for Pedersen commitment blinding
// using a domain-separated subkey distinct from FE encryption.
func (sm *OTPRF) PRFScalarCommit(label []byte, baseKey []byte, counter uint64) (*big.Int, error) {
	if sm.Params == nil || sm.Params.CommitParams == nil || sm.Params.CommitParams.Order == nil {
		return nil, errors.New("commitment params/order not set")
	}
	subKey, err := DeriveSubkey(baseKey, []byte(prfDomainCommit), 0)
	if err != nil {
		return nil, err
	}
	// Use PRF stream to derive scalar bytes, then reduce modulo group order.
	raw, err := prfStreamBytes(subKey, label, counter, 64)
	if err != nil {
		return nil, err
	}
	return scalarFromBytesMod(raw, sm.Params.CommitParams.Order), nil
}

// PRFScalarCommitStream derives a stream of scalars for Pedersen commitment
// blinding using a single AES-OFB stream (like FE encryption).
func (sm *OTPRF) PRFScalarCommitStream(label []byte, baseKey []byte, counter uint64, count int) ([]*big.Int, error) {
	if count <= 0 {
		return nil, errors.New("count must be > 0")
	}
	if sm.Params == nil || sm.Params.CommitParams == nil || sm.Params.CommitParams.Order == nil {
		return nil, errors.New("commitment params/order not set")
	}
	subKey, err := DeriveSubkey(baseKey, []byte(prfDomainCommit), 0)
	if err != nil {
		return nil, err
	}
	c, err := aes.NewCipher(subKey)
	if err != nil {
		return nil, err
	}
	stream := cipher.NewOFB(c, deriveIV(label, counter))

	out := make([]*big.Int, count)
	buf := make([]byte, 64)
	for i := 0; i < count; i++ {
		stream.XORKeyStream(buf, buf)
		out[i] = scalarFromBytesMod(buf, sm.Params.CommitParams.Order)
	}
	return out, nil
}

func prfStreamBytes(key []byte, label []byte, counter uint64, outLen int) ([]byte, error) {
	if outLen <= 0 {
		return nil, errors.New("invalid output length")
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := deriveIV(label, counter)
	stream := cipher.NewOFB(c, iv)
	out := make([]byte, outLen)
	stream.XORKeyStream(out, out)
	return out, nil
}

func feStream(baseKey []byte, label []byte, counter uint64) (cipher.Stream, error) {
	subKey, err := DeriveSubkey(baseKey, []byte(prfDomainFE), 0)
	if err != nil {
		return nil, err
	}
	c, err := aes.NewCipher(subKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewOFB(c, deriveIV(label, counter)), nil
}

func deriveIV(label []byte, counter uint64) []byte {
	iv := make([]byte, aes.BlockSize)
	if len(label) >= aes.BlockSize {
		copy(iv, label[:aes.BlockSize])
	} else {
		copy(iv, label)
	}

	var counterBytes [8]byte
	binary.BigEndian.PutUint64(counterBytes[:], counter)
	for i := 0; i < len(counterBytes); i++ {
		iv[aes.BlockSize-len(counterBytes)+i] ^= counterBytes[i]
	}
	return iv
}

func scalarFromBytesMod(b []byte, mod *big.Int) *big.Int {
	x := new(big.Int).SetBytes(b)
	if mod == nil {
		return x
	}
	return x.Mod(x, mod)
}

func resolveCounter(params *Params, counter uint64) uint64 {
	if counter != 0 {
		return counter
	}
	return params.Counter
}

func workers(vecLen, zetaBytes int, mod *big.Int, msk [][]byte, y data.Matrix, label []byte, counter uint64, chIn chan int, chOut chan *big.Int, wg *sync.WaitGroup) {
	defer wg.Done()
	sum := big.NewInt(0)
	for i := range chIn {
		stream, err := feStream(msk[i], label, counter)
		if err != nil {
			fmt.Println("error creating aes stream", err)
			continue
		}

		for j := 0; j < vecLen; {
			ks := make([]byte, zetaBytes)
			stream.XORKeyStream(ks, ks)

			zeta := new(big.Int).SetBytes(ks)
			if !rejsampling || zeta.Cmp(mod) <= 0 {
				sum.Add(sum, new(big.Int).Mul(zeta, y[i][j]))
				sum.Mod(sum, mod)
				j++
			}
		}
	}
	chOut <- sum
}

// DeriveKey takes master secret key and matrix y, returns functional key.
func (sm *OTPRF) DeriveKey(msk [][]byte, y data.Matrix, c *big.Int, label []byte, nrWorkers int, counter uint64) (*big.Int, error) {
	z := big.NewInt(0)

	var wg sync.WaitGroup
	chOut := make(chan *big.Int, sm.Params.NumClients)
	chIn := make(chan int)

	for i := 0; i < nrWorkers; i++ {
		wg.Add(1)
		go workers(sm.Params.VecLen, sm.Params.ZetaBytes, sm.Params.ModulusL, msk, y, label, resolveCounter(sm.Params, counter), chIn, chOut, &wg)
	}

	for i := 0; i < len(y); i++ {
		for j := 0; j < len(y[0]); j++ {
			if y[i][j].Cmp(big.NewInt(0)) != 0 {
				chIn <- i
				break
			}
		}
	}

	close(chIn)
	go func() {
		wg.Wait()
		close(chOut)
	}()

	for results := range chOut {
		z.Add(z, results)
		z.Mod(z, sm.Params.ModulusL)
	}

	z.Add(z, new(big.Int).Mul(c, big.NewInt(-1)))
	z.Mod(z, sm.Params.ModulusL)

	return z, nil
}

// Decrypt accepts encrypted vectors and computes the inner product (mirrors noisy.Decrypt).
func (sm *OTPRF) Decrypt(cipher []data.Vector, deckey *big.Int, y data.Matrix) (*big.Int, error) {
	sum := big.NewInt(0)
	for i := 0; i < sm.Params.NumClients; i++ {
		interm, err := cipher[i].Dot(y[i])
		if err != nil {
			return nil, err
		}
		sum.Add(sum, interm)
	}

	res := new(big.Int).Sub(sum, deckey)
	res.Mod(res, sm.Params.ModulusL)
	if res.Cmp(new(big.Int).Div(sm.Params.ModulusL, big.NewInt(2))) == 1 {
		res = new(big.Int).Sub(res, sm.Params.ModulusL)
	}
	return res, nil
}

// VerifyCommitment verifies that commitment opens to the given message using r.
// This is the basic Pedersen opening check for verifiability.
func (sm *OTPRF) VerifyCommitment(com *Commitment, m, r *big.Int) (bool, error) {
	if sm.Params == nil || sm.Params.CommitParams == nil {
		return false, errors.New("commitment params not set")
	}
	return VerifyOpen(sm.Params.CommitParams, com, m, r)
}
