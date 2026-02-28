package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"vn-mife/gofe/innerprod/vnmife"
)

func TestProtocolCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	authorityPath := filepath.Join(dir, "authority.json")
	clientOnePath := filepath.Join(dir, "client-1.json")
	clientTwoPath := filepath.Join(dir, "client-2.json")
	ciphertextsPath := filepath.Join(dir, "ciphertexts.json")
	commitmentsPath := filepath.Join(dir, "commitments.json")
	queryPath := filepath.Join(dir, "query.json")
	queryDigestPath := filepath.Join(dir, "query-digest.json")
	authorityMaterialPath := filepath.Join(dir, "authority-material.json")
	aggregatorMessagePath := filepath.Join(dir, "aggregator-message.json")
	analystMessagePath := filepath.Join(dir, "analyst-message.json")
	envelopePath := filepath.Join(dir, "envelope.json")
	verificationPath := filepath.Join(dir, "verification.json")

	if err := runSetup([]string{"--authority", authorityPath, "--client-id", "client-1", "--client-key-out", clientOnePath, "--vec-len", "2", "--bound-x", "10", "--bound-y", "10", "--bound-n", "0"}); err != nil {
		t.Fatal(err)
	}
	if err := runSetup([]string{"--authority", authorityPath, "--client-id", "client-2", "--client-key-out", clientTwoPath}); err != nil {
		t.Fatal(err)
	}
	clientIDsJSON := `["client-1","client-2"]`
	for _, input := range []struct {
		key string
		x   string
	}{
		{clientOnePath, `[1,2]`},
		{clientTwoPath, `[3,4]`},
	} {
		if err := runEncrypt([]string{
			"--client-key", input.key,
			"--client-ids", clientIDsJSON,
			"--session", "query-1",
			"--x", input.x,
			"--out", ciphertextsPath,
			"--commitments-out", commitmentsPath,
		}); err != nil {
			t.Fatal(err)
		}
	}

	var ciphertexts ciphertextBundle
	if err := readJSONFile(ciphertextsPath, &ciphertexts); err != nil {
		t.Fatal(err)
	}
	if ciphertexts.Counter < uint64(1)<<63 {
		t.Fatal("test session must exercise Java long/Go uint64 counter interop")
	}
	authorityPublic, authorityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	analystPublic, analystPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aggregatorPublic, aggregatorPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	query := vnmife.Query{
		QID:                 "query-1",
		AnalystPublicKey:    hex.EncodeToString(analystPublic),
		AggregatorPublicKey: hex.EncodeToString(aggregatorPublic),
		Weights: [][]vnmife.Integer{
			{vnmife.NewInteger(big.NewInt(2)), vnmife.NewInteger(big.NewInt(3))},
			{vnmife.NewInteger(big.NewInt(4)), vnmife.NewInteger(big.NewInt(5))},
		},
		ClientIDs: []string{"client-1", "client-2"},
		Label:     base64.StdEncoding.EncodeToString(ciphertexts.Label),
		Counter:   int64(ciphertexts.Counter),
	}
	if err := writeJSONFile(queryPath, query); err != nil {
		t.Fatal(err)
	}
	if err := runQueryDigest([]string{"--query-file", queryPath, "--out", queryDigestPath}); err != nil {
		t.Fatal(err)
	}
	var queryDigest queryDigestOutput
	if err := readJSONFile(queryDigestPath, &queryDigest); err != nil {
		t.Fatal(err)
	}
	if err := runDeriveAuthority([]string{"--authority", authorityPath, "--query-file", queryPath, "--out", authorityMaterialPath}); err != nil {
		t.Fatal(err)
	}
	if err := runAggregate([]string{"--commitments", commitmentsPath, "--query-file", queryPath, "--out", aggregatorMessagePath}); err != nil {
		t.Fatal(err)
	}

	decryptOutput, err := captureStdout(t, func() error {
		return runDecrypt([]string{
			"--ciphertexts", ciphertextsPath,
			"--functional-key", authorityMaterialPath,
			"--weights", `[[2,3],[4,5]]`,
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	var decrypted []string
	if err := json.Unmarshal(decryptOutput, &decrypted); err != nil {
		t.Fatal(err)
	}
	if len(decrypted) != 1 || decrypted[0] != "40" {
		t.Fatalf("unexpected decrypted result: %v", decrypted)
	}

	var authorityMessage vnmife.AuthorityMessage
	if err := readJSONFile(authorityMaterialPath, &authorityMessage); err != nil {
		t.Fatal(err)
	}
	var aggregatorMessage vnmife.AggregatorMessage
	if err := readJSONFile(aggregatorMessagePath, &aggregatorMessage); err != nil {
		t.Fatal(err)
	}
	resultValue, ok := new(big.Int).SetString(decrypted[0], 10)
	if !ok {
		t.Fatal("invalid decrypted result")
	}
	analystMessage := vnmife.AnalystMessage{
		QueryDigest: append([]byte(nil), authorityMessage.QueryDigest...),
		Result:      vnmife.NewInteger(resultValue),
	}
	if err := writeJSONFile(analystMessagePath, analystMessage); err != nil {
		t.Fatal(err)
	}

	authoritySignature := signFile(t, "authority", authorityMaterialPath, authorityPrivate, dir)
	analystSignature := signFile(t, "analyst", analystMessagePath, analystPrivate, dir)
	aggregatorSignature := signFile(t, "aggregator", aggregatorMessagePath, aggregatorPrivate, dir)
	envelope := vnmife.VerificationEnvelope{
		Query:              query,
		AuthorityPublicKey: hex.EncodeToString(authorityPublic),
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
	if err := writeJSONFile(envelopePath, envelope); err != nil {
		t.Fatal(err)
	}
	if err := runVerify([]string{"--envelope-file", envelopePath, "--query-digest", base64.StdEncoding.EncodeToString(queryDigest.QueryDigest), "--out", verificationPath}); err != nil {
		t.Fatal(err)
	}
	var verification vnmife.VerificationResult
	if err := readJSONFile(verificationPath, &verification); err != nil {
		t.Fatal(err)
	}
	if !verification.Valid || !verification.AuthoritySignatureValid || !verification.AnalystSignatureValid || !verification.AggregatorSignatureValid || !verification.CommitmentValid {
		t.Fatalf("unexpected verification result: %+v", verification)
	}

	invalidEnvelope := envelope
	invalidEnvelope.Analyst.Signature = append([]byte(nil), envelope.Analyst.Signature...)
	invalidEnvelope.Analyst.Signature[0] ^= 1
	if err := writeJSONFile(envelopePath, invalidEnvelope); err != nil {
		t.Fatal(err)
	}
	invalidOutput, verifyErr := captureStdout(t, func() error {
		return runVerify([]string{"--envelope-file", envelopePath, "--query-digest", base64.StdEncoding.EncodeToString(queryDigest.QueryDigest)})
	})
	if verifyErr == nil {
		t.Fatal("invalid signature produced a successful verify exit")
	}
	if err := json.Unmarshal(invalidOutput, &verification); err != nil {
		t.Fatalf("invalid verify did not emit structured JSON: %v", err)
	}
	if verification.Valid || verification.AnalystSignatureValid || !verification.AuthoritySignatureValid || !verification.AggregatorSignatureValid {
		t.Fatalf("unexpected invalid verification result: %+v", verification)
	}
}

func signFile(t *testing.T, role, messagePath string, privateKey ed25519.PrivateKey, dir string) []byte {
	t.Helper()
	keyPath := filepath.Join(dir, role+"-key.txt")
	outPath := filepath.Join(dir, role+"-signature.json")
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(privateKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runSign([]string{"--role", role, "--message-file", messagePath, "--secret-key-file", keyPath, "--out", outPath}); err != nil {
		t.Fatal(err)
	}
	var output signatureOutput
	if err := readJSONFile(outPath, &output); err != nil {
		t.Fatal(err)
	}
	return output.Signature
}

func captureStdout(t *testing.T, fn func() error) ([]byte, error) {
	t.Helper()
	outputPath := filepath.Join(t.TempDir(), "stdout-"+strconv.FormatInt(int64(os.Getpid()), 10))
	output, err := os.Create(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stdout
	os.Stdout = output
	runErr := fn()
	os.Stdout = original
	if err := output.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	return raw, runErr
}
