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

package noisy_test

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"
	"time"

	"vn-mife/gofe/data"
	"vn-mife/gofe/innerprod/noisy"
	"vn-mife/gofe/sample"
	"github.com/stretchr/testify/assert"
)

func randomCounter(t *testing.T) uint64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("Error during counter sampling: %v", err)
	}
	counter := binary.BigEndian.Uint64(b[:])
	if counter == 0 {
		return 1
	}
	return counter
}

func TestSimpleOTPRF(t *testing.T) {
	// choose the parameters for the schem

	vecLen := 200
	numClient := 1000
	boundX := big.NewInt(128)
	boundN := big.NewInt(128)
	start := time.Now()
	// build the scheme
	fe := noisy.NewOTPRF(numClient, vecLen, boundX, boundX, boundN)
	//mod := fe.Params.ModulusL

	// generate master secret key
	masterSecKey := fe.GenerateKeys()

	prevCounterToggle := noisy.EnableOTPRFCounter
	noisy.EnableOTPRFCounter = true
	defer func() {
		noisy.EnableOTPRFCounter = prevCounterToggle
	}()

	counter := randomCounter(t)

	// sample vectors that will be encrypted
	sampler := sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundX), big.NewInt(1)), boundX)
	x := make(data.Matrix, numClient)

	var err error

	for i := 0; i < numClient; i++ {
		x[i], err = data.NewRandomVector(vecLen, sampler)

		if err != nil {
			t.Fatalf("Error during message sampling: %v", err)
		}

	}

	label := make([]byte, 16)
	// encrypt vectors
	cipher := make([]data.Vector, numClient)
	for i := 0; i < numClient; i++ {
		cipher[i], err = fe.Encrypt(x[i], label, masterSecKey[i], counter)
		if err != nil {
			t.Fatalf("Error during encryption: %v", err)
		}
	}

	// sample function vectors

	y := make(data.Matrix, numClient)
	y[0] = data.NewConstantVector(vecLen, big.NewInt(0))
	for i := 1; i < numClient; i++ {
		y[i], err = data.NewRandomVector(vecLen, sampler)

		if err != nil {
			t.Fatalf("Error during message sampling: %v", err)
		}

	}
	//fmt.Printf("y: %v\n", y)

	// sample noise
	sampler = sample.NewUniformRange(new(big.Int).Add(new(big.Int).Neg(boundN), big.NewInt(1)), boundN)
	noise, _ := sampler.Sample()

	// derive a functional key for matrix y
	key, err := fe.DeriveKey(masterSecKey, y, noise, label, 2, counter)
	if err != nil {
		fmt.Printf("Error during derive key: %v", err)
	}

	// simulate a decryptor
	decryptor := noisy.NewOTPRFFromParams(fe.Params)

	// decryptor decrypts the quadratic function without knowing
	// vectors x and c

	sum, err := decryptor.Decrypt(cipher, key, y)
	fmt.Println("time total: ", time.Since(start))
	if err != nil {

		t.Fatalf("Error during decryption: %v", err)
	}

	// check the correctness of the result
	sumCheck := big.NewInt(0)

	for i := 0; i < numClient; i++ {
		interm, err := x[i].Dot(y[i])
		if err != nil {

			t.Fatalf("Error during decryption: %v", err)
		}

		sumCheck.Add(sumCheck, interm)
	}
	sumCheck.Add(sumCheck, noise)
	//sumCheck = new(big.Int).Mod(sumCheck, mod)

	//fmt.Printf("sum: %v\n", sum)
	//fmt.Printf("sumCheck: %v\n", sumCheck)
	assert.Equal(t, sum.Cmp(sumCheck), 0, "obtained incorrect sum")

}
