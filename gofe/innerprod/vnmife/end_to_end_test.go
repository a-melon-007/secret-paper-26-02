/*
 * Copyright (c) 2018 XLAB d.o.o
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package vnmife_test

import (
	"crypto/rand"
	"encoding/binary"
	"math/big"
	"testing"

	"vn-mife/gofe/data"
	"vn-mife/gofe/innerprod/vnmife"
	"vn-mife/gofe/sample"
)

func TestEndToEndWithCommitment(t *testing.T) {
	vecLen := 32
	numClient := 50
	boundX := big.NewInt(128)
	boundY := big.NewInt(64)
	boundN := big.NewInt(1)
	t.Logf("params: numClient=%d vecLen=%d boundX=%s boundY=%s boundN=%s", numClient, vecLen, boundX, boundY, boundN)

	fe := vnmife.NewOTPRF(numClient, vecLen, boundX, boundY, boundN)
	commitParams, err := vnmife.NewDefaultCommitParams()
	if err != nil {
		t.Fatalf("commit params: %v", err)
	}
	fe.Params.CommitParams = commitParams

	if err := vnmife.CheckResultBoundAgainstCommitGroup(fe.Params); err != nil {
		t.Fatalf("bound check: %v", err)
	}
	bound, _ := vnmife.MaxResultAbsBound(fe.Params)
	t.Logf("max result bound: %s", bound.String())

	msk := fe.GenerateKeys()

	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("counter: %v", err)
	}
	counter := binary.BigEndian.Uint64(b[:])
	if counter == 0 {
		counter = 1
	}

	samplerX := sample.NewUniformRange(big.NewInt(0), boundX)
	x := make(data.Matrix, numClient)
	for i := 0; i < numClient; i++ {
		x[i], err = data.NewRandomVector(vecLen, samplerX)
		if err != nil {
			t.Fatalf("x sample: %v", err)
		}
	}

	label := make([]byte, 16)
	cipher := make([]data.Vector, numClient)
	for i := 0; i < numClient; i++ {
		cipher[i], err = fe.Encrypt(x[i], label, msk[i], counter)
		if err != nil {
			t.Fatalf("encrypt: %v", err)
		}
	}

	samplerY := sample.NewUniformRange(big.NewInt(0), boundY)
	y := make(data.Matrix, numClient)
	for i := 0; i < numClient; i++ {
		y[i], err = data.NewRandomVector(vecLen, samplerY)
		if err != nil {
			t.Fatalf("y sample: %v", err)
		}
	}
	// Sample noise and include it in the final commitment.
	noise := big.NewInt(0)
	if boundN.Sign() > 0 {
		samplerN := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundN), big.NewInt(1)), boundN)
		noise, err = samplerN.Sample()
		if err != nil {
			t.Fatalf("noise sample: %v", err)
		}
	}
	key, err := fe.DeriveKey(msk, y, noise, label, 2, counter)
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}

	decryptor := vnmife.NewOTPRFFromParams(fe.Params)
	sum, err := decryptor.Decrypt(cipher, key, y)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	t.Logf("decrypted sum: %s", sum.String())

	// Phase 1 (clients): commit to each x[i][j] without weights.
	plainCommits := make([][]*vnmife.Commitment, numClient)
	plainR := make([][]*big.Int, numClient)
	rSum := big.NewInt(0)
	mSum := big.NewInt(0)
	for i := 0; i < numClient; i++ {
		plainCommits[i] = make([]*vnmife.Commitment, vecLen)
		plainR[i] = make([]*big.Int, vecLen)
		for j := 0; j < vecLen; j++ {
			mi := x[i][j]

			labelIJ := make([]byte, 16)
			binary.BigEndian.PutUint64(labelIJ[:8], uint64(i))
			binary.BigEndian.PutUint64(labelIJ[8:], uint64(j))

			ri, err := fe.PRFScalarCommit(labelIJ, msk[i], counter)
			if err != nil {
				t.Fatalf("prf commit: %v", err)
			}

			ci, err := vnmife.CommitScalar(commitParams, mi, ri)
			if err != nil {
				t.Fatalf("commit: %v", err)
			}
			plainCommits[i][j] = ci
			plainR[i][j] = ri
		}
	}

	// Phase 2 (evaluator): apply weights y[i][j] and aggregate commitments.
	var weightedCommits []*vnmife.Commitment
	for i := 0; i < numClient; i++ {
		for j := 0; j < vecLen; j++ {
			weight := y[i][j]
			cw, err := vnmife.ScaleCommitment(commitParams, plainCommits[i][j], weight)
			if err != nil {
				t.Fatalf("scale commit: %v", err)
			}
			weightedCommits = append(weightedCommits, cw)

			mSum.Add(mSum, new(big.Int).Mul(weight, x[i][j]))
			rSum.Add(rSum, new(big.Int).Mul(weight, plainR[i][j]))
		}
	}
	mSum.Mod(mSum, commitParams.Order)
	rSum.Mod(rSum, commitParams.Order)

	// Add commitment for noise (unweighted).
	noiseLabel := []byte("noise")
	rNoise, err := fe.PRFScalarCommit(noiseLabel, msk[0], counter)
	if err != nil {
		t.Fatalf("prf noise: %v", err)
	}
	noiseCommit, err := vnmife.CommitScalar(commitParams, noise, rNoise)
	if err != nil {
		t.Fatalf("noise commit: %v", err)
	}
	weightedCommits = append(weightedCommits, noiseCommit)
	mSum.Add(mSum, noise)
	rSum.Add(rSum, rNoise)
	mSum.Mod(mSum, commitParams.Order)
	rSum.Mod(rSum, commitParams.Order)

	commSum, err := vnmife.AddCommitments(commitParams, weightedCommits)
	if err != nil {
		t.Fatalf("add commits: %v", err)
	}

	// check if Commit(sum, rSum) == commSum
	ok, err := vnmife.VerifyOpen(commitParams, commSum, sum, rSum)
	if err != nil {
		t.Fatalf("verify open: %v", err)
	}
	if !ok {
		t.Fatalf("commitment verification failed")
	}
	t.Logf("commitment verified for summed value")

	// Sanity: decrypted sum should match plaintext sum + noise
	if sum.Cmp(mSum) != 0 {
		t.Fatalf("sum mismatch")
	}
}
