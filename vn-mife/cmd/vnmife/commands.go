package main

import (
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"slices"

	"vn-mife/gofe/innerprod/vnmife"
)

func runSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	authorityPath := fs.String("authority", "", "path to authority JSON")
	clientID := fs.String("client-id", "", "client identifier")
	clientKeyOut := fs.String("client-key-out", "", "path for single-client key JSON")
	vecLen := fs.Int("vec-len", 0, "vector length per client")
	boundX := fs.String("bound-x", "", "absolute bound for x entries")
	boundY := fs.String("bound-y", "", "absolute bound for weight entries")
	boundN := fs.String("bound-n", "0", "absolute noise bound")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *authorityPath == "" || *clientID == "" || *clientKeyOut == "" {
		return fmt.Errorf("authority, client-id and client-key-out are required")
	}

	state, err := loadOrInitAuthority(*authorityPath, *vecLen, *boundX, *boundY, *boundN)
	if err != nil {
		return err
	}
	if state.Clients == nil {
		state.Clients = make(map[string][]byte)
	}

	key, ok := state.Clients[*clientID]
	if !ok {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return fmt.Errorf("generate client key: %w", err)
		}
		state.Clients[*clientID] = key
		if err := writeJSONFile(*authorityPath, state); err != nil {
			return err
		}
	}

	clientFile := clientKeyFile{
		ClientID: *clientID,
		VecLen:   state.VecLen,
		BoundX:   copyBigIntValue(state.BoundX),
		BoundY:   copyBigIntValue(state.BoundY),
		BoundN:   copyBigIntValue(state.BoundN),
		Key:      append([]byte(nil), key...),
	}

	return writeJSONFile(*clientKeyOut, clientFile)
}

func runEncrypt(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	clientKeyPath := fs.String("client-key", "", "path to single-client key JSON")
	clientIDsArg := fs.String("client-ids", "", "JSON array describing participating clients in order")
	session := fs.String("session", "", "computation/session identifier")
	xArg := fs.String("x", "", "JSON vector for the client input")
	xFilePath := fs.String("x-file", "", "path to JSON file containing the client input vector")
	outPath := fs.String("out", "", "path for ciphertext bundle JSON")
	commitmentsOutPath := fs.String("commitments-out", "", "path for separate commitment bundle JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *clientKeyPath == "" || *clientIDsArg == "" || *session == "" || *outPath == "" {
		return fmt.Errorf("client-key, client-ids, session and out are required")
	}
	if *commitmentsOutPath != "" && *commitmentsOutPath == *outPath {
		return fmt.Errorf("commitments-out must differ from out")
	}

	var clientFile clientKeyFile
	if err := readJSONFile(*clientKeyPath, &clientFile); err != nil {
		return err
	}

	clientIDs, err := parseClientIDs(*clientIDsArg)
	if err != nil {
		return err
	}
	if !slices.Contains(clientIDs, clientFile.ClientID) {
		return fmt.Errorf("client-id %q is not part of client-ids", clientFile.ClientID)
	}

	xRaw, err := loadJSONInput(*xArg, *xFilePath, "--x", "--x-file")
	if err != nil {
		return err
	}
	x, err := parseVector(xRaw)
	if err != nil {
		return fmt.Errorf("parse --x: %w", err)
	}
	if len(x) != clientFile.VecLen {
		return fmt.Errorf("x has length %d, want %d", len(x), clientFile.VecLen)
	}
	if err := x.CheckBound(clientFile.BoundX.value); err != nil {
		return fmt.Errorf("x exceeds configured bound-x: %w", err)
	}

	params, err := buildParams(len(clientIDs), clientFile.VecLen, clientFile.BoundX.value, clientFile.BoundY.value, clientFile.BoundN.value)
	if err != nil {
		return err
	}
	label, counter := deriveSessionMetadata(*session, clientIDs)

	fe := vnmife.NewOTPRFFromParams(params)
	ct, err := fe.Encrypt(x, label, clientFile.Key, counter)
	if err != nil {
		return err
	}

	var commitmentBytes [][]byte
	if *commitmentsOutPath != "" {
		blindings, err := fe.PRFScalarCommitStream(label, clientFile.Key, counter, len(x))
		if err != nil {
			return err
		}
		commitmentBytes = make([][]byte, len(x))
		for i := range x {
			commitment, err := vnmife.CommitScalar(params.CommitParams, x[i], blindings[i])
			if err != nil {
				return err
			}
			commitmentBytes[i] = append([]byte(nil), commitment.Bytes...)
		}
	}

	bundle := ciphertextBundle{
		Session:   *session,
		ClientIDs: append([]string(nil), clientIDs...),
		Params:    paramsToJSON(params),
		Label:     append([]byte(nil), label...),
		Counter:   counter,
	}
	if fileExists(*outPath) {
		if err := readJSONFile(*outPath, &bundle); err != nil {
			return err
		}
		if err := ensureCipherBundleMetadata(bundle, *session, clientIDs, paramsToJSON(params), label, counter); err != nil {
			return err
		}
	}

	replaced := false
	entry := ciphertextEntry{
		ClientID:   clientFile.ClientID,
		Ciphertext: vectorToStrings(ct),
	}
	for i := range bundle.Ciphertexts {
		if bundle.Ciphertexts[i].ClientID == clientFile.ClientID {
			bundle.Ciphertexts[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		bundle.Ciphertexts = append(bundle.Ciphertexts, entry)
	}

	if err := writeJSONFile(*outPath, bundle); err != nil {
		return err
	}

	if *commitmentsOutPath == "" {
		return nil
	}
	commitmentFile := commitmentBundle{
		Session:   *session,
		ClientIDs: append([]string(nil), clientIDs...),
		Params:    paramsToJSON(params),
		Label:     append([]byte(nil), label...),
		Counter:   counter,
	}
	if fileExists(*commitmentsOutPath) {
		if err := readJSONFile(*commitmentsOutPath, &commitmentFile); err != nil {
			return err
		}
		if err := ensureCommitmentBundleMetadata(commitmentFile, *session, clientIDs, paramsToJSON(params), label, counter); err != nil {
			return err
		}
	}

	commitmentEntry := commitmentEntry{
		ClientID:    clientFile.ClientID,
		Commitments: commitmentBytes,
	}
	replaced = false
	for i := range commitmentFile.Commitments {
		if commitmentFile.Commitments[i].ClientID == clientFile.ClientID {
			commitmentFile.Commitments[i] = commitmentEntry
			replaced = true
			break
		}
	}
	if !replaced {
		commitmentFile.Commitments = append(commitmentFile.Commitments, commitmentEntry)
	}
	return writeJSONFile(*commitmentsOutPath, commitmentFile)
}

func runDeriveKey(args []string) error {
	fs := flag.NewFlagSet("derive-key", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	authorityPath := fs.String("authority", "", "path to authority JSON")
	clientIDsArg := fs.String("client-ids", "", "JSON array describing participating clients in order")
	session := fs.String("session", "", "computation/session identifier")
	weightsArg := fs.String("weights", "", "JSON matrix for weights")
	weightsFilePath := fs.String("weights-file", "", "path to JSON file containing the weight matrix")
	outPath := fs.String("out", "", "path for functional key JSON")
	workers := fs.Int("workers", runtime.NumCPU(), "number of worker goroutines")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *authorityPath == "" || *clientIDsArg == "" || *session == "" || *outPath == "" {
		return fmt.Errorf("authority, client-ids, session and out are required")
	}

	var state authorityState
	if err := readJSONFile(*authorityPath, &state); err != nil {
		return err
	}

	clientIDs, err := parseClientIDs(*clientIDsArg)
	if err != nil {
		return err
	}
	weightsRaw, err := loadJSONInput(*weightsArg, *weightsFilePath, "--weights", "--weights-file")
	if err != nil {
		return err
	}
	weights, err := parseMatrix(weightsRaw)
	if err != nil {
		return fmt.Errorf("parse --weights: %w", err)
	}
	if !weights.CheckDims(len(clientIDs), state.VecLen) {
		return fmt.Errorf("weights has dimensions %dx%d, want %dx%d", weights.Rows(), weights.Cols(), len(clientIDs), state.VecLen)
	}
	if err := weights.CheckBound(state.BoundY.value); err != nil {
		return fmt.Errorf("weights exceeds configured bound-y: %w", err)
	}

	msk := make([][]byte, len(clientIDs))
	for i, clientID := range clientIDs {
		key, ok := state.Clients[clientID]
		if !ok {
			return fmt.Errorf("client-id %q not found in authority state", clientID)
		}
		msk[i] = append([]byte(nil), key...)
	}

	params, err := buildParams(len(clientIDs), state.VecLen, state.BoundX.value, state.BoundY.value, state.BoundN.value)
	if err != nil {
		return err
	}
	label, counter := deriveSessionMetadata(*session, clientIDs)

	fe := vnmife.NewOTPRFFromParams(params)
	key, err := fe.DeriveKey(msk, weights, big.NewInt(0), label, *workers, counter)
	if err != nil {
		return err
	}

	return writeJSONFile(*outPath, functionalKeyFile{
		Session:       *session,
		ClientIDs:     append([]string(nil), clientIDs...),
		Params:        paramsToJSON(params),
		Label:         append([]byte(nil), label...),
		Counter:       counter,
		FunctionalKey: bigIntValue{value: key},
	})
}

func runDecrypt(args []string) error {
	fs := flag.NewFlagSet("decrypt", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	ciphertextsPath := fs.String("ciphertexts", "", "path to ciphertext bundle JSON")
	functionalKeyPath := fs.String("functional-key", "", "path to functional key JSON")
	weightsArg := fs.String("weights", "", "JSON matrix for weights")
	weightsFilePath := fs.String("weights-file", "", "path to JSON file containing the weight matrix")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if *ciphertextsPath == "" || *functionalKeyPath == "" {
		return fmt.Errorf("ciphertexts and functional-key are required")
	}

	var bundle ciphertextBundle
	if err := readJSONFile(*ciphertextsPath, &bundle); err != nil {
		return err
	}
	var keyFile functionalKeyFile
	if err := readJSONFile(*functionalKeyPath, &keyFile); err != nil {
		return err
	}
	if keyFile.FunctionalKey.value == nil {
		var authorityMaterial authorityMaterialFile
		if err := readJSONFile(*functionalKeyPath, &authorityMaterial); err != nil {
			return err
		}
		keyFile = functionalKeyFile{
			Session:       authorityMaterial.Session,
			ClientIDs:     authorityMaterial.ClientIDs,
			Params:        authorityMaterial.Params,
			Label:         authorityMaterial.Label,
			Counter:       authorityMaterial.Counter,
			FunctionalKey: bigIntValue{value: authorityMaterial.FunctionalKey.BigInt()},
		}
	}
	if err := ensureMatchingMetadata(bundle, keyFile); err != nil {
		return err
	}

	params, err := bundle.Params.toParams()
	if err != nil {
		return err
	}

	weightsRaw, err := loadJSONInput(*weightsArg, *weightsFilePath, "--weights", "--weights-file")
	if err != nil {
		return err
	}
	weights, err := parseMatrix(weightsRaw)
	if err != nil {
		return fmt.Errorf("parse --weights: %w", err)
	}
	if !weights.CheckDims(len(bundle.ClientIDs), params.VecLen) {
		return fmt.Errorf("weights has dimensions %dx%d, want %dx%d", weights.Rows(), weights.Cols(), len(bundle.ClientIDs), params.VecLen)
	}

	ciphertexts, err := bundleToOrderedCiphertexts(bundle)
	if err != nil {
		return err
	}

	fe := vnmife.NewOTPRFFromParams(params)
	result, err := fe.Decrypt(ciphertexts, keyFile.FunctionalKey.value, weights)
	if err != nil {
		return err
	}

	return json.NewEncoder(os.Stdout).Encode([]string{result.String()})
}
