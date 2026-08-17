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

package main

import (
	"bufio"
	"crypto/ed25519"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log"
	"math"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"vn-mife/gofe/innerprod/vnmife"

	"vn-mife/gofe/data"
	"vn-mife/gofe/innerprod/noisy"

	"github.com/gtank/ristretto255"
)

func UNUSED(...interface{}) {}

// performs benchmarking on DyNo, VN-MIFE and DIFFPipe and stores it in a file
// rounds: describes the number of rounds that time is averaged about
// warmupRounds: describes the number of rounds that are performed before the benchmark
// distr: describes how the data set is distritbuted between n and m, possible values: 0, 0.5 and 1
func main() {
	results := "./results/benchmarking_runtime.txt"
	prefix := "./artifact/benchmarking/datasets/"
	postfix := ".txt"
	format := "millisec"
	conversion := map[string]float64{
		"sec":      1000000000.0,
		"millisec": 1000000.0,
		"nanosec":  1.0,
	}

	datapoints := []int{100, 10000, 1000000}
	boundX := int(math.Pow(2, 16))
	boundY := int(math.Pow(2, 7))

	distribution := []float64{0, 0.5} //, 1}
	rounds := 5_000
	warmupRounds := 10
	nrWorkers := runtime.NumCPU()
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))

	write(results, "benchmarking DyNo, VN-MIFE, DiffPIPE\nTimes in "+format+"\n n & m & Scheme & Setup & KeyGen & Enc & Dec & ComCreate & ComOpen & ComAgg & ComVerify\n", false)

	for _, dp := range datapoints {
		for _, distr := range distribution {
			//set n and m
			var n, m int
			if distr == 0 {
				n = 1
				m = dp
			} else if distr == 0.5 {
				n = int(math.Sqrt(float64(dp)))
				m = int(math.Sqrt(float64(dp)))

			} else if distr == 1 {
				n = dp
				m = 1
			} else {
				fmt.Println("distribution not supported")
			}

			//read data and func
			plaintexts := loadData(prefix+"data_"+fmt.Sprint(dp)+postfix, n, m)
			yplain := loadData(prefix+"func_"+fmt.Sprint(dp)+postfix, n, m)

			// warmup to reduce first-run effects
			for w := 0; w < warmupRounds; w++ {
				_, _, _, _ = NMCFE(plaintexts, yplain, boundX, boundY, nrWorkers, 0)
			}

			// test DyNo
			tS, tE, tKG, tD := 0.0, 0.0, 0.0, 0.0
			for r := 0; r < rounds; r++ {
				timeS, timeE, timeKG, timeD := NMCFE(plaintexts, yplain, boundX, boundY, nrWorkers, 0)

				tS += float64(timeS.Nanoseconds()) / float64(rounds)
				tE += float64(timeE.Nanoseconds()) / float64(rounds)
				tKG += float64(timeKG.Nanoseconds()) / float64(rounds)
				tD += float64(timeD.Nanoseconds()) / float64(rounds)
			}

			//write results
			write(results, fmt.Sprintf(" %v & %v & DyNo & %.3f & %.3f & %.3f & %.3f & - & - & - & -\\\\\n",
				n, m, tS/conversion[format], tKG/conversion[format], tE/conversion[format], tD/conversion[format]), true)

			// test VN-MIFE
			tS, tE, tKG, tD, tCC, tCS, tCO, tCV := 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
			for r := 0; r < rounds; r++ {
				timeS, timeE, timeKG, timeD, timeCC, timeCS, timeCO, timeCV := VNMIFE(plaintexts, yplain, boundX, boundY, nrWorkers, randomCounter(rng))
				tS += float64(timeS.Nanoseconds()) / float64(rounds)
				tE += float64(timeE.Nanoseconds()) / float64(rounds)
				tKG += float64(timeKG.Nanoseconds()) / float64(rounds)
				tD += float64(timeD.Nanoseconds()) / float64(rounds)
				tCC += float64(timeCC.Nanoseconds()) / float64(rounds)
				tCS += float64(timeCS.Nanoseconds()) / float64(rounds)
				tCO += float64(timeCO.Nanoseconds()) / float64(rounds)
				tCV += float64(timeCV.Nanoseconds()) / float64(rounds)
			}

			write(results, fmt.Sprintf(" %v & %v & VN-MIFE & %.3f & %.3f & %.3f & %.3f & %.3f & %.3f & %.3f & %.3f\\\\\n", n, m,
				tS/conversion[format], tKG/conversion[format], tE/conversion[format], tD/conversion[format],
				tCC/conversion[format], tCO/conversion[format], tCS/conversion[format], tCV/conversion[format]), true)

			//test DiffPIPE
			tS, tE, tKG, tD = 0.0, 0.0, 0.0, 0.0
			for r := 0; r < rounds; r++ {
				timeS, timeE, timeKG, timeD := DiffPIPE(plaintexts, yplain, boundX, boundY, nrWorkers)
				tS += float64(timeS.Nanoseconds()) / float64(rounds)
				tE += float64(timeE.Nanoseconds()) / float64(rounds)
				tKG += float64(timeKG.Nanoseconds()) / float64(rounds)
				tD += float64(timeD.Nanoseconds()) / float64(rounds)
			}

			//write results
			write(results, fmt.Sprintf(" %v & %v & DiffPIPE & %.3f & %.3f & %.3f & %.3f & - & - & - & -\\\\\n",
				n, m, tS/conversion[format], tKG/conversion[format], tE/conversion[format], tD/conversion[format]), true)
		}

	}

	UNUSED(datapoints, results)
}

// DiffPIPE computes runtimes for Diffpipe on given data set with given function
func DiffPIPE(plaintexts, yplain []data.Vector, boundX, boundY, nrWorkers int) (time.Duration, time.Duration, time.Duration, time.Duration) {
	var tSetup, tEnc, tKeyGen, tDec time.Duration
	secLevel := 2
	clients := len(plaintexts)
	attributes := len(plaintexts[0])
	//fmt.Println("Diffpipe")

	//generate Authority with Params and Keys
	start := time.Now()
	fe := noisy.NewOTNHMultiIPE(secLevel, clients, attributes, big.NewInt(int64(boundX)), big.NewInt(int64(boundY)))
	msk, pk, _ := fe.GenerateKeys()
	tSetup = time.Since(start)
	//fmt.Println("finished Setup")
	//	encrypt vectors
	wg := sync.WaitGroup{}
	cipher := make(data.MatrixG1, clients)

	input := make(chan int)
	start = time.Now()

	for i := 0; i < nrWorkers; i++ {
		wg.Add(1)
		go workersDiffPIPE(plaintexts, cipher, msk, fe, input, &wg)

	}
	for i := 0; i < clients; i++ {
		input <- i
	}

	close(input)

	wg.Wait()
	tEnc = time.Since(start)
	//fmt.Println("finished encryption")
	// derive a functional key for matrix y
	start = time.Now()
	key, err := fe.DeriveKey(yplain, msk, 0)
	tKeyGen = time.Since(start)
	if err != nil {
		fmt.Printf("Error during derive key: %v", err)
	}

	// decrypt
	start = time.Now()
	_, err = fe.Decrypt(cipher, key, pk)
	//fmt.Printf("res DiffPIPE: %v\n", res)
	tDec = time.Since(start)

	if err != nil {

		log.Fatalf("Error during decryption: %v", err)
	}

	return tSetup, tEnc, tKeyGen, tDec
}

// NMCFE computes runtimes for DiffPIPE on given data set with given function
func NMCFE(plaintexts, yplain []data.Vector, boundX, boundY, nrWorkers int, counter uint64) (time.Duration, time.Duration, time.Duration, time.Duration) {
	var tSetup, tEnc, tKeyGen, tDec time.Duration

	// build the scheme
	start := time.Now()
	numClient := len(yplain)
	vecLen := len(yplain[0])
	fe := noisy.NewOTPRF(numClient, vecLen, big.NewInt(int64(boundX)), big.NewInt(int64(boundY)), big.NewInt(0))

	prevCounterToggle := noisy.EnableOTPRFCounter
	noisy.EnableOTPRFCounter = counter != 0
	defer func() {
		noisy.EnableOTPRFCounter = prevCounterToggle
	}()

	// generate master secret key
	masterSecKey := fe.GenerateKeys()
	tSetup = time.Since(start)

	//encrypt vectors
	wg := sync.WaitGroup{}
	label := make([]byte, 16)
	cipher := make([]data.Vector, numClient)

	input := make(chan int)
	start = time.Now()

	for i := 0; i < nrWorkers; i++ {
		wg.Add(1)
		go workersMCFE(plaintexts, label, cipher, masterSecKey, fe, input, &wg, counter)

	}
	for i := 0; i < numClient; i++ {
		input <- i
	}

	close(input)

	wg.Wait()
	tEnc = time.Since(start)

	// derive a functional key for matrix y
	start = time.Now()
	key, err := fe.DeriveKey(masterSecKey, yplain, big.NewInt(0), label, nrWorkers, counter)
	tKeyGen = time.Since(start)
	if err != nil {
		fmt.Printf("Error during derive key: %v\n", err)
	}

	// decrypt
	start = time.Now()
	_, err = fe.Decrypt(cipher, key, yplain)

	if err != nil {
		fmt.Printf("Error during decryption:  %v\n", err)
	}
	//	fmt.Printf("res MCFE: %v\n", res)
	tDec = time.Since(start)

	if err != nil {

		log.Fatalf("Error during decryption: %v", err)
	}

	return tSetup, tEnc, tKeyGen, tDec

}

// VNMIFE computes runtimes for VN-MIFE with commitment verification.
func VNMIFE(plaintexts, yplain []data.Vector, boundX, boundY, nrWorkers int, counter uint64) (time.Duration, time.Duration, time.Duration, time.Duration, time.Duration, time.Duration, time.Duration, time.Duration) {
	var tSetup, tEnc, tKeyGen, tDec, tCommitCreate, tCommitSum, tComOpening, tCommitVerify time.Duration

	// Setup
	start := time.Now()
	numClient := len(yplain)
	vecLen := len(yplain[0])
	fe := vnmife.NewOTPRF(numClient, vecLen, big.NewInt(int64(boundX)), big.NewInt(int64(boundY)), big.NewInt(0))
	commitParams, err := vnmife.NewDefaultCommitParams()
	if err != nil {
		log.Fatal(err)
	}
	fe.Params.CommitParams = commitParams
	if err := vnmife.CheckResultBoundAgainstCommitGroup(fe.Params); err != nil {
		log.Fatal(err)
	}

	msk := fe.GenerateKeys()
	label := make([]byte, 16)
	cipher := make([]data.Vector, numClient)

	// Create the three role-specific signing key pairs once during setup.
	authorityPub, authorityPriv, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	analystPub, analystPriv, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	aggregatorPub, aggregatorPriv, err := ed25519.GenerateKey(crand.Reader)
	if err != nil {
		log.Fatal(err)
	}

	tSetup = time.Since(start)

	// Encryption
	start = time.Now()
	{
		ch := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < nrWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range ch {
					ct, err := fe.Encrypt(plaintexts[i], label, msk[i], counter)
					if err != nil {
						log.Fatal(err)
					}
					cipher[i] = ct
				}
			}()
		}
		for i := 0; i < numClient; i++ {
			ch <- i
		}
		close(ch)
		wg.Wait()
	}
	tEnc = time.Since(start)

	// Create noisy function decryption key
	start = time.Now()
	key, err := fe.DeriveKey(msk, yplain, big.NewInt(0), label, nrWorkers, counter)
	if err != nil {
		log.Fatal(err)
	}
	tKeyGen = time.Since(start)

	// Decrypt / Function Eval
	start = time.Now()
	sum, err := fe.Decrypt(cipher, key, yplain)
	if err != nil {
		log.Fatal(err)
	}
	tDec = time.Since(start)

	gElem, err := vnmife.DecodeElem(commitParams.G)
	if err != nil {
		log.Fatal(err)
	}
	hElem, err := vnmife.DecodeElem(commitParams.H)
	if err != nil {
		log.Fatal(err)
	}

	// Create opening
	start = time.Now()
	// Precompute blinding values r_i,j as part of setup.
	rVals := make([][]*big.Int, numClient)
	for i := 0; i < numClient; i++ {
		rVals[i] = make([]*big.Int, vecLen)
	}
	// Parallelize r_i,j generation.
	{
		ch := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < nrWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range ch {
					labelI := make([]byte, 16)
					binary.BigEndian.PutUint64(labelI[:8], uint64(i))
					rs, err := fe.PRFScalarCommitStream(labelI, msk[i], counter, vecLen)
					if err != nil {
						log.Fatal(err)
					}
					for j := 0; j < vecLen; j++ {
						rVals[i][j] = rs[j]
					}
				}
			}()
		}
		for i := 0; i < numClient; i++ {
			ch <- i
		}
		close(ch)
		wg.Wait()
	}
	rSumScalar := new(ristretto255.Scalar).Zero()
	openingCh := make(chan *ristretto255.Scalar, nrWorkers)
	openingIdx := make(chan int)
	var openingWg sync.WaitGroup
	weightScalars := make([][]*ristretto255.Scalar, numClient)
	rScalars := make([][]*ristretto255.Scalar, numClient)
	for i := 0; i < numClient; i++ {
		weightScalars[i] = make([]*ristretto255.Scalar, vecLen)
		rScalars[i] = make([]*ristretto255.Scalar, vecLen)
		for j := 0; j < vecLen; j++ {
			weightScalars[i][j] = vnmife.ScalarFromBigMod(yplain[i][j], commitParams.Order)
			rScalars[i][j] = vnmife.ScalarFromBigMod(rVals[i][j], commitParams.Order)
		}
	}
	for w := 0; w < nrWorkers; w++ {
		openingWg.Add(1)
		go func() {
			defer openingWg.Done()
			rLocal := new(ristretto255.Scalar).Zero()
			for idx := range openingIdx {
				i := idx / vecLen
				j := idx % vecLen
				var tmp ristretto255.Scalar
				tmp.Multiply(weightScalars[i][j], rScalars[i][j])
				rLocal.Add(rLocal, &tmp)
			}
			openingCh <- rLocal
		}()
	}
	for idx := 0; idx < numClient*vecLen; idx++ {
		openingIdx <- idx
	}
	close(openingIdx)
	openingWg.Wait()
	close(openingCh)
	for rLocal := range openingCh {
		rSumScalar.Add(rSumScalar, rLocal)
	}
	queryDigest := sha256.Sum256([]byte("vnmife-benchmark-query"))
	noiseCommitment, err := vnmife.CommitScalar(commitParams, big.NewInt(0), big.NewInt(0))
	if err != nil {
		log.Fatal(err)
	}
	authorityMessage := vnmife.AuthorityMessage{
		QueryDigest:     queryDigest[:],
		FunctionalKey:   vnmife.NewInteger(key),
		Opening:         vnmife.NewInteger(scalarToBig(rSumScalar)),
		NoiseCommitment: noiseCommitment.Bytes,
	}
	authoritySignature, err := vnmife.SignAuthority(authorityPriv, authorityMessage)
	if err != nil {
		log.Fatal(err)
	}

	tComOpening = time.Since(start)

	// Commit creation (unweighted commitments to x[i][j])
	start = time.Now()
	commitElems := make([]*ristretto255.Element, numClient*vecLen)
	{
		ch := make(chan int)
		var wg sync.WaitGroup
		for w := 0; w < nrWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range ch {
					i := idx / vecLen
					j := idx % vecLen
					mi := plaintexts[i][j]
					ri := rVals[i][j]

					mScalar := vnmife.ScalarFromBigMod(mi, commitParams.Order)
					rScalar := vnmife.ScalarFromBigMod(ri, commitParams.Order)

					var gm, hr ristretto255.Element
					gm.ScalarMult(mScalar, gElem)
					hr.ScalarMult(rScalar, hElem)
					elem := new(ristretto255.Element)
					elem.Add(&gm, &hr)

					commitElems[idx] = elem
				}
			}()
		}
		for idx := 0; idx < numClient*vecLen; idx++ {
			ch <- idx
		}
		close(ch)
		wg.Wait()
	}
	tCommitCreate = time.Since(start)

	// Commit aggregation/sum (apply weights here)
	start = time.Now()
	var acc ristretto255.Element
	acc.Set(ristretto255.NewIdentityElement())
	// re-compute weighted scalars, because the analyst has to re-do the work (can not use the computation of the authority)
	for i := 0; i < numClient; i++ {
		weightScalars[i] = make([]*ristretto255.Scalar, vecLen)
		rScalars[i] = make([]*ristretto255.Scalar, vecLen)
		for j := 0; j < vecLen; j++ {
			weightScalars[i][j] = vnmife.ScalarFromBigMod(yplain[i][j], commitParams.Order)
			rScalars[i][j] = vnmife.ScalarFromBigMod(rVals[i][j], commitParams.Order)
		}
	}

	type sumResult struct {
		acc *ristretto255.Element
	}
	sumCh := make(chan sumResult, nrWorkers)
	sumIdx := make(chan int)
	var sumWg sync.WaitGroup
	for w := 0; w < nrWorkers; w++ {
		sumWg.Add(1)
		go func() {
			defer sumWg.Done()
			accLocal := new(ristretto255.Element).Zero()
			for idx := range sumIdx {
				i := idx / vecLen
				j := idx % vecLen
				weight := weightScalars[i][j]
				var weighted ristretto255.Element
				weighted.ScalarMult(weight, commitElems[idx])
				accLocal.Add(accLocal, &weighted)
			}
			sumCh <- sumResult{acc: accLocal}
		}()
	}
	for idx := 0; idx < numClient*vecLen; idx++ {
		sumIdx <- idx
	}
	close(sumIdx)
	sumWg.Wait()
	close(sumCh)

	for res := range sumCh {
		acc.Add(&acc, res.acc)
	}
	tCommitSum = time.Since(start)

	commSum := &vnmife.Commitment{Bytes: acc.Bytes()}
	analystMessage := vnmife.AnalystMessage{
		QueryDigest: queryDigest[:],
		Result:      vnmife.NewInteger(sum),
	}
	aggregatorMessage := vnmife.AggregatorMessage{
		QueryDigest:          queryDigest[:],
		AggregatedCommitment: commSum.Bytes,
	}
	analystSignature, err := vnmife.SignAnalyst(analystPriv, analystMessage)
	if err != nil {
		log.Fatal(err)
	}
	aggregatorSignature, err := vnmife.SignAggregator(aggregatorPriv, aggregatorMessage)
	if err != nil {
		log.Fatal(err)
	}
	envelope := vnmife.VerificationEnvelope{
		Query: vnmife.Query{
			AnalystPublicKey:    base64.StdEncoding.EncodeToString(analystPub),
			AggregatorPublicKey: base64.StdEncoding.EncodeToString(aggregatorPub),
		},
		AuthorityPublicKey: base64.StdEncoding.EncodeToString(authorityPub),
		Authority: vnmife.SignedAuthorityMessage{
			Message:   authorityMessage,
			Signature: authoritySignature,
		},
		Analyst: vnmife.SignedAnalystMessage{
			Message:   analystMessage,
			Signature: analystSignature,
		},
		Aggregator: vnmife.SignedAggregatorMessage{
			Message:   aggregatorMessage,
			Signature: aggregatorSignature,
		},
	}

	// ComVerify uses the consumer's cached digest and the shared production
	// function. This measures all three role-bound signature verifications and
	// the commitment equation, without CLI process or JSON overhead.
	start = time.Now()
	verification := vnmife.VerifyEnvelopeWithDigest(envelope, queryDigest[:], commitParams)
	if !verification.Valid {
		log.Fatalf("commitment/signature verification failed: %+v", verification)
	}

	tCommitVerify = time.Since(start)

	return tSetup, tEnc, tKeyGen, tDec, tCommitCreate, tCommitSum, tComOpening, tCommitVerify
}

func workersMCFE(x []data.Vector, label []byte, cipher []data.Vector, masterSecKey [][]byte, fe *noisy.OTPRF, input chan int, wg *sync.WaitGroup, counter uint64) {

	defer wg.Done()
	var err error

	for i := range input {
		cipher[i], err = fe.Encrypt(x[i], label, masterSecKey[i], counter)

		if err != nil {
			log.Fatalf("Error during encryption: %v", err)
		}
	}
}

func workersDiffPIPE(x []data.Vector, cipher data.MatrixG1, msk *noisy.OTNHMultiIPESecKey, fe *noisy.OTNHMultiIPE, input chan int, wg *sync.WaitGroup) {

	defer wg.Done()
	var err error

	for i := range input {
		cipher[i], err = fe.Encrypt(x[i], msk.BHat[i])
		if err != nil {
			log.Fatalf("Error during encryption: %v", err)
		}
	}
}

func randomCounter(rng *rand.Rand) uint64 {
	counter := rng.Uint64()
	if counter == 0 {
		return 1
	}
	return counter
}

func scalarToBig(scalar *ristretto255.Scalar) *big.Int {
	littleEndian := append([]byte(nil), scalar.Bytes()...)
	for left, right := 0, len(littleEndian)-1; left < right; left, right = left+1, right-1 {
		littleEndian[left], littleEndian[right] = littleEndian[right], littleEndian[left]
	}
	return new(big.Int).SetBytes(littleEndian)
}

// writes results into file
func write(filename string, message string, append bool) {

	var file *os.File
	var err error

	dir := filepath.Dir(filename)
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			log.Fatal(err)
		}
	}

	if append {
		file, err = os.OpenFile(filename, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0755)
	} else {
		file, err = os.OpenFile(filename, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0755)
	}

	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()

	_, err = file.WriteString(message)
	if err != nil {
		log.Fatal(err)
	}

}

// generates data for benchmarking
func generateData(datapoints []int, boundX, boundY int) {
	//data sets have 10000 attr per line

	prefix := "./datasets/"
	postfix := ".txt"

	for _, dp := range datapoints {
		data := make([]string, dp)
		y := make([]string, dp)

		for i := 0; i < dp; i++ {
			data[i] = fmt.Sprint(rand.Intn(int(boundX)))
			y[i] = fmt.Sprint(rand.Intn(boundY))
		}
		if dp < 10000 {
			write(prefix+"data_"+fmt.Sprint(dp)+postfix, strings.Join(data, ", "), false)
			write(prefix+"func_"+fmt.Sprint(dp)+postfix, strings.Join(y, ", "), false)

		} else {
			write(prefix+"data_"+fmt.Sprint(dp)+postfix, "", false)
			write(prefix+"func_"+fmt.Sprint(dp)+postfix, "", false)
			for i := 0; i < dp/10000; i++ {
				write(prefix+"data_"+fmt.Sprint(dp)+postfix, strings.Join(data[10000*i:10000*(i+1)], ", ")+"\n", true)
				write(prefix+"func_"+fmt.Sprint(dp)+postfix, strings.Join(y[10000*i:10000*(i+1)], ", ")+"\n", true)
			}
		}
	}
}

// loads data for benchmarking
func loadData(filename string, n, m int) []data.Vector {
	// Open the file
	file, err := os.Open(filename)
	if err != nil {
		log.Fatal(err)
	}
	defer file.Close()

	// Read the original matrix
	var values []int64
	scanner := bufio.NewScanner(file)
	const maxBufferSize = 1024 * 1024
	scanner.Buffer(make([]byte, maxBufferSize), maxBufferSize)
	nOld := 0
	mOld := 0
	for scanner.Scan() {
		nOld++
		line := scanner.Text()
		nums := strings.Fields(line)
		mOld = len(nums)
		for _, num := range nums { // Remove any commas or whitespace
			num = strings.TrimSpace(strings.ReplaceAll(num, ",", ""))
			val, err := strconv.Atoi(num)
			if err != nil {
				log.Fatal(err)
			}
			values = append(values, int64(val))
		}

	}

	// Check if an error occurred during scanning
	if err := scanner.Err(); err != nil {
		fmt.Println("Error while scanning:", err)
	}

	// Check if the number of values matches the new matrix dimensions
	if len(values) != n*m {
		log.Fatal(fmt.Sprintf("new dimension does not fit to data set (old n=%v, m=%v,  new n=%v, m=%v)", nOld, mOld, n, m))
	}

	// Reshape into a new matrix
	matrix := make([]data.Vector, n)

	for i := 0; i < n; i++ {
		matrix[i] = data.NewConstantVector(m, big.NewInt(0))
		for j := 0; j < m; j++ {
			matrix[i][j] = big.NewInt(values[i*m+j])
		}
	}
	return matrix
}
