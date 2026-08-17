package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"slices"
	"strings"

	"vn-mife/gofe/data"
	"vn-mife/gofe/innerprod/vnmife"
)

func runQueryDigest(args []string) error {
	fs := flag.NewFlagSet("query-digest", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	queryPath := fs.String("query", "", "path to query JSON")
	queryFilePath := fs.String("query-file", "", "path to query JSON")
	outPath := fs.String("out", "", "optional path for digest JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := choosePath(*queryPath, *queryFilePath, "query", "query-file")
	if err != nil {
		return err
	}
	query, err := readQuery(path)
	if err != nil {
		return err
	}
	digest, err := vnmife.QueryDigest(query)
	if err != nil {
		return err
	}
	return writeJSONOutput(*outPath, queryDigestOutput{QueryDigest: digest})
}

func runSign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	role := fs.String("role", "", "authority, analyst, or aggregator")
	messagePath := fs.String("message", "", "path to role-specific message JSON")
	messageFilePath := fs.String("message-file", "", "path to role-specific message JSON")
	secretKey := fs.String("secret-key", "", "hex or base64 Ed25519 seed/private key")
	secretKeyPath := fs.String("secret-key-file", "", "path containing an Ed25519 seed/private key")
	queryDigest := fs.String("query-digest", "", "optional hex or base64 query digest")
	outPath := fs.String("out", "", "optional path for signature JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := choosePath(*messagePath, *messageFilePath, "message", "message-file")
	if err != nil {
		return err
	}
	privateKeyText, err := loadSecretKey(*secretKey, *secretKeyPath)
	if err != nil {
		return err
	}
	privateKey, err := vnmife.DecodeEd25519PrivateKey(privateKeyText)
	if err != nil {
		return err
	}

	var suppliedDigest []byte
	if *queryDigest != "" {
		suppliedDigest, err = vnmife.DecodeProtocolBytes(*queryDigest)
		if err != nil {
			return fmt.Errorf("query-digest: %w", err)
		}
		if len(suppliedDigest) != 32 {
			return fmt.Errorf("query-digest must contain 32 bytes")
		}
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	var signature []byte
	switch *role {
	case "authority":
		var message vnmife.AuthorityMessage
		if err := json.Unmarshal(raw, &message); err != nil {
			return fmt.Errorf("decode authority message: %w", err)
		}
		if err := applySuppliedDigest(&message.QueryDigest, suppliedDigest); err != nil {
			return err
		}
		signature, err = vnmife.SignAuthority(privateKey, message)
	case "analyst":
		var message vnmife.AnalystMessage
		if err := json.Unmarshal(raw, &message); err != nil {
			return fmt.Errorf("decode analyst message: %w", err)
		}
		if err := applySuppliedDigest(&message.QueryDigest, suppliedDigest); err != nil {
			return err
		}
		signature, err = vnmife.SignAnalyst(privateKey, message)
	case "aggregator":
		var message vnmife.AggregatorMessage
		if err := json.Unmarshal(raw, &message); err != nil {
			return fmt.Errorf("decode aggregator message: %w", err)
		}
		if err := applySuppliedDigest(&message.QueryDigest, suppliedDigest); err != nil {
			return err
		}
		signature, err = vnmife.SignAggregator(privateKey, message)
	default:
		return fmt.Errorf("role must be authority, analyst, or aggregator")
	}
	if err != nil {
		return err
	}
	return writeJSONOutput(*outPath, signatureOutput{Signature: signature})
}

func runDeriveAuthority(args []string) error {
	fs := flag.NewFlagSet("derive-authority", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	authorityPath := fs.String("authority", "", "path to authority JSON")
	queryPath := fs.String("query", "", "path to query JSON")
	queryFilePath := fs.String("query-file", "", "path to query JSON")
	outPath := fs.String("out", "", "path for authority material JSON")
	workers := fs.Int("workers", runtime.NumCPU(), "number of worker goroutines")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *authorityPath == "" || *outPath == "" {
		return fmt.Errorf("authority and out are required")
	}
	if *workers <= 0 {
		return fmt.Errorf("workers must be positive")
	}
	path, err := choosePath(*queryPath, *queryFilePath, "query", "query-file")
	if err != nil {
		return err
	}
	query, err := readQuery(path)
	if err != nil {
		return err
	}

	var state authorityState
	if err := readJSONFile(*authorityPath, &state); err != nil {
		return err
	}
	weights, err := queryWeights(query)
	if err != nil {
		return err
	}
	if !weights.CheckDims(len(query.ClientIDs), state.VecLen) {
		return fmt.Errorf("weights has dimensions %dx%d, want %dx%d", weights.Rows(), weights.Cols(), len(query.ClientIDs), state.VecLen)
	}
	if err := weights.CheckBound(state.BoundY.value); err != nil {
		return fmt.Errorf("weights exceeds configured bound-y: %w", err)
	}

	msk := make([][]byte, len(query.ClientIDs))
	for i, clientID := range query.ClientIDs {
		key, ok := state.Clients[clientID]
		if !ok {
			return fmt.Errorf("client-id %q not found in authority state", clientID)
		}
		msk[i] = append([]byte(nil), key...)
	}
	params, err := buildParams(len(query.ClientIDs), state.VecLen, state.BoundX.value, state.BoundY.value, state.BoundN.value)
	if err != nil {
		return err
	}
	label, err := query.LabelBytes()
	if err != nil {
		return err
	}
	counter := uint64(query.Counter)
	noise, err := sampleBoundedNoise(state.BoundN.value)
	if err != nil {
		return err
	}
	fe := vnmife.NewOTPRFFromParams(params)
	functionalKey, err := fe.DeriveKey(msk, weights, noise, label, *workers, counter)
	if err != nil {
		return err
	}
	opening, noiseCommitment, err := deriveOpeningAndNoiseCommitment(fe, msk, weights, label, counter, noise)
	if err != nil {
		return err
	}
	digest, err := vnmife.QueryDigest(query)
	if err != nil {
		return err
	}

	return writeJSONFile(*outPath, authorityMaterialFile{
		Session:   query.QID,
		ClientIDs: append([]string(nil), query.ClientIDs...),
		Params:    paramsToJSON(params),
		Label:     append([]byte(nil), label...),
		Counter:   counter,
		AuthorityMessage: vnmife.AuthorityMessage{
			QueryDigest:     digest,
			FunctionalKey:   vnmife.NewInteger(functionalKey),
			Opening:         vnmife.NewInteger(opening),
			NoiseCommitment: append([]byte(nil), noiseCommitment.Bytes...),
		},
	})
}

func runAggregate(args []string) error {
	fs := flag.NewFlagSet("aggregate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	commitmentsPath := fs.String("commitments", "", "path to commitment bundle JSON")
	queryPath := fs.String("query", "", "path to query JSON")
	queryFilePath := fs.String("query-file", "", "path to query JSON")
	outPath := fs.String("out", "", "path for aggregator message JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *commitmentsPath == "" || *outPath == "" {
		return fmt.Errorf("commitments and out are required")
	}
	path, err := choosePath(*queryPath, *queryFilePath, "query", "query-file")
	if err != nil {
		return err
	}
	query, err := readQuery(path)
	if err != nil {
		return err
	}
	var bundle commitmentBundle
	if err := readJSONFile(*commitmentsPath, &bundle); err != nil {
		return err
	}
	if bundle.Session != query.QID {
		return fmt.Errorf("qid does not match commitment bundle session")
	}
	if !slices.Equal(bundle.ClientIDs, query.ClientIDs) {
		return fmt.Errorf("clientIds do not match commitment bundle")
	}
	label, err := query.LabelBytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(bundle.Label, label) {
		return fmt.Errorf("label does not match commitment bundle")
	}
	if bundle.Counter != uint64(query.Counter) {
		return fmt.Errorf("counter does not match commitment bundle")
	}
	params, err := bundle.Params.toParams()
	if err != nil {
		return err
	}
	if params.CommitParams == nil {
		return fmt.Errorf("commitment parameters are missing")
	}
	if len(query.Weights) != len(bundle.ClientIDs) || len(query.Weights[0]) != params.VecLen {
		return fmt.Errorf("query weights dimensions do not match commitment bundle")
	}
	commitments, err := bundleToOrderedCommitments(bundle)
	if err != nil {
		return err
	}
	flatWeights := make([]*big.Int, 0, len(query.ClientIDs)*params.VecLen)
	for _, row := range query.WeightBigInts() {
		flatWeights = append(flatWeights, row...)
	}
	aggregated, err := vnmife.AddWeightedCommitments(params.CommitParams, commitments, flatWeights)
	if err != nil {
		return err
	}
	digest, err := vnmife.QueryDigest(query)
	if err != nil {
		return err
	}
	return writeJSONFile(*outPath, vnmife.AggregatorMessage{
		QueryDigest:          digest,
		AggregatedCommitment: append([]byte(nil), aggregated.Bytes...),
	})
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	envelopePath := fs.String("envelope", "", "path to verification envelope JSON")
	envelopeFilePath := fs.String("envelope-file", "", "path to verification envelope JSON")
	queryDigest := fs.String("query-digest", "", "optional cached query digest in hex or base64")
	outPath := fs.String("out", "", "optional path for verification result JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	path, err := choosePath(*envelopePath, *envelopeFilePath, "envelope", "envelope-file")
	if err != nil {
		return err
	}
	var envelope vnmife.VerificationEnvelope
	if err := readJSONFile(path, &envelope); err != nil {
		return err
	}
	params, err := vnmife.NewDefaultCommitParams()
	if err != nil {
		return err
	}
	var result vnmife.VerificationResult
	if *queryDigest == "" {
		result = vnmife.VerifyEnvelope(envelope, params)
	} else {
		digest, err := vnmife.DecodeProtocolBytes(*queryDigest)
		if err != nil {
			return fmt.Errorf("query-digest: %w", err)
		}
		result = vnmife.VerifyEnvelopeWithDigest(envelope, digest, params)
	}
	if err := writeJSONOutput(*outPath, result); err != nil {
		return err
	}
	if !result.Valid {
		return errors.New("verification failed")
	}
	return nil
}

func readQuery(path string) (vnmife.Query, error) {
	var query vnmife.Query
	if err := readJSONFile(path, &query); err != nil {
		return query, err
	}
	if err := query.Validate(); err != nil {
		return query, fmt.Errorf("invalid query: %w", err)
	}
	return query, nil
}

func queryWeights(query vnmife.Query) (data.Matrix, error) {
	weights := query.WeightBigInts()
	matrix := make(data.Matrix, len(weights))
	for row := range weights {
		matrix[row] = make(data.Vector, len(weights[row]))
		for column := range weights[row] {
			if weights[row][column] == nil {
				return nil, fmt.Errorf("weight [%d][%d] is missing", row, column)
			}
			matrix[row][column] = weights[row][column]
		}
	}
	return matrix, nil
}

func deriveOpeningAndNoiseCommitment(fe *vnmife.OTPRF, msk [][]byte, weights data.Matrix, label []byte, counter uint64, noise *big.Int) (*big.Int, *vnmife.Commitment, error) {
	params := fe.Params.CommitParams
	if params == nil || params.Order == nil {
		return nil, nil, fmt.Errorf("commitment parameters are missing")
	}
	rNoise, err := rand.Int(rand.Reader, params.Order)
	if err != nil {
		return nil, nil, fmt.Errorf("sample noise blinding: %w", err)
	}
	opening := new(big.Int).Set(rNoise)
	for i := range weights {
		blindings, err := fe.PRFScalarCommitStream(label, msk[i], counter, len(weights[i]))
		if err != nil {
			return nil, nil, err
		}
		for j := range weights[i] {
			opening.Add(opening, new(big.Int).Mul(weights[i][j], blindings[j]))
		}
	}
	opening.Mod(opening, params.Order)
	noiseCommitment, err := vnmife.CommitScalar(params, noise, rNoise)
	if err != nil {
		return nil, nil, err
	}
	return opening, noiseCommitment, nil
}

func sampleBoundedNoise(bound *big.Int) (*big.Int, error) {
	if bound == nil || bound.Sign() < 0 {
		return nil, fmt.Errorf("bound-n must be non-negative")
	}
	if bound.Sign() == 0 {
		return big.NewInt(0), nil
	}
	width := new(big.Int).Add(new(big.Int).Mul(bound, big.NewInt(2)), big.NewInt(1))
	noise, err := rand.Int(rand.Reader, width)
	if err != nil {
		return nil, fmt.Errorf("sample noise: %w", err)
	}
	return noise.Sub(noise, bound), nil
}

func bundleToOrderedCommitments(bundle commitmentBundle) ([]*vnmife.Commitment, error) {
	index := make(map[string][][]byte, len(bundle.Commitments))
	for _, entry := range bundle.Commitments {
		if _, exists := index[entry.ClientID]; exists {
			return nil, fmt.Errorf("commitments for client-id %q appear multiple times", entry.ClientID)
		}
		index[entry.ClientID] = entry.Commitments
	}
	commitments := make([]*vnmife.Commitment, 0, len(bundle.ClientIDs)*bundle.Params.VecLen)
	for _, clientID := range bundle.ClientIDs {
		row, ok := index[clientID]
		if !ok {
			return nil, fmt.Errorf("missing commitments for client-id %q", clientID)
		}
		if len(row) != bundle.Params.VecLen {
			return nil, fmt.Errorf("client-id %q has %d commitments, want %d", clientID, len(row), bundle.Params.VecLen)
		}
		for _, encoded := range row {
			commitment := &vnmife.Commitment{Bytes: append([]byte(nil), encoded...)}
			if _, err := vnmife.DecodeCommit(commitment); err != nil {
				return nil, fmt.Errorf("client-id %q has invalid commitment: %w", clientID, err)
			}
			commitments = append(commitments, commitment)
		}
	}
	return commitments, nil
}

func choosePath(primary, alias, primaryName, aliasName string) (string, error) {
	if primary != "" && alias != "" {
		return "", fmt.Errorf("%s and %s are mutually exclusive", primaryName, aliasName)
	}
	if primary != "" {
		return primary, nil
	}
	if alias != "" {
		return alias, nil
	}
	return "", fmt.Errorf("%s or %s is required", primaryName, aliasName)
}

func writeJSONOutput(path string, value interface{}) error {
	if path != "" {
		return writeJSONFile(path, value)
	}
	return json.NewEncoder(os.Stdout).Encode(value)
}

func loadSecretKey(inlineValue, filePath string) (string, error) {
	if inlineValue != "" && filePath != "" {
		return "", fmt.Errorf("secret-key and secret-key-file are mutually exclusive")
	}
	if inlineValue != "" {
		return inlineValue, nil
	}
	if filePath == "" {
		return "", fmt.Errorf("secret-key or secret-key-file is required")
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", filePath, err)
	}
	trimmed := strings.TrimSpace(string(raw))
	var encoded string
	if json.Unmarshal(raw, &encoded) == nil && encoded != "" {
		return encoded, nil
	}
	var object map[string]string
	if json.Unmarshal(raw, &object) == nil {
		for _, key := range []string{"secretKey", "privateKey", "secret_key", "private_key"} {
			if object[key] != "" {
				return object[key], nil
			}
		}
	}
	if trimmed == "" {
		return "", fmt.Errorf("secret-key-file is empty")
	}
	return trimmed, nil
}

func applySuppliedDigest(messageDigest *[]byte, supplied []byte) error {
	if len(supplied) == 0 {
		return nil
	}
	if len(*messageDigest) == 0 {
		*messageDigest = append([]byte(nil), supplied...)
		return nil
	}
	if !bytes.Equal(*messageDigest, supplied) {
		return fmt.Errorf("query-digest does not match message queryDigest")
	}
	return nil
}
