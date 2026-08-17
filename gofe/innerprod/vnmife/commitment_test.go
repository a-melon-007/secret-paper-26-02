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
	"math/big"
	"testing"

	"vn-mife/gofe/innerprod/vnmife"
)

func randScalar(t *testing.T, mod *big.Int) *big.Int {
	if mod == nil {
		t.Fatalf("modulus is nil")
	}
	x, err := rand.Int(rand.Reader, mod)
	if err != nil {
		t.Fatalf("error sampling scalar: %v", err)
	}
	return x
}

func TestCommitOpen(t *testing.T) {
	params, err := vnmife.NewCommitParams([]byte("vnmife-commit-test"))
	if err != nil {
		t.Fatalf("commit params: %v", err)
	}

	m := randScalar(t, params.Order)
	r := randScalar(t, params.Order)

	com, err := vnmife.CommitScalar(params, m, r)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}

	ok, err := vnmife.VerifyOpen(params, com, m, r)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Fatalf("expected commitment to verify")
	}
}

func TestCommitAdd(t *testing.T) {
	params, err := vnmife.NewCommitParams([]byte("vnmife-commit-test"))
	if err != nil {
		t.Fatalf("commit params: %v", err)
	}

	m1 := randScalar(t, params.Order)
	r1 := randScalar(t, params.Order)
	m2 := randScalar(t, params.Order)
	r2 := randScalar(t, params.Order)

	c1, err := vnmife.CommitScalar(params, m1, r1)
	if err != nil {
		t.Fatalf("commit1: %v", err)
	}
	c2, err := vnmife.CommitScalar(params, m2, r2)
	if err != nil {
		t.Fatalf("commit2: %v", err)
	}

	csum, err := vnmife.AddCommitments(params, []*vnmife.Commitment{c1, c2})
	if err != nil {
		t.Fatalf("add: %v", err)
	}

	mSum := new(big.Int).Add(m1, m2)
	mSum.Mod(mSum, params.Order)
	rSum := new(big.Int).Add(r1, r2)
	rSum.Mod(rSum, params.Order)

	ok, err := vnmife.VerifyOpen(params, csum, mSum, rSum)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Fatalf("expected summed commitment to verify")
	}
}

func TestCommitWeightedAdd(t *testing.T) {
	params, err := vnmife.NewCommitParams([]byte("vnmife-commit-test"))
	if err != nil {
		t.Fatalf("commit params: %v", err)
	}

	m1 := randScalar(t, params.Order)
	r1 := randScalar(t, params.Order)
	m2 := randScalar(t, params.Order)
	r2 := randScalar(t, params.Order)

	w1 := randScalar(t, params.Order)
	w2 := randScalar(t, params.Order)

	c1, err := vnmife.CommitScalar(params, m1, r1)
	if err != nil {
		t.Fatalf("commit1: %v", err)
	}
	c2, err := vnmife.CommitScalar(params, m2, r2)
	if err != nil {
		t.Fatalf("commit2: %v", err)
	}

	csum, err := vnmife.AddWeightedCommitments(params, []*vnmife.Commitment{c1, c2}, []*big.Int{w1, w2})
	if err != nil {
		t.Fatalf("add weighted: %v", err)
	}

	mSum := new(big.Int).Add(new(big.Int).Mul(w1, m1), new(big.Int).Mul(w2, m2))
	mSum.Mod(mSum, params.Order)
	rSum := new(big.Int).Add(new(big.Int).Mul(w1, r1), new(big.Int).Mul(w2, r2))
	rSum.Mod(rSum, params.Order)

	ok, err := vnmife.VerifyOpen(params, csum, mSum, rSum)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !ok {
		t.Fatalf("expected weighted commitment to verify")
	}
}
