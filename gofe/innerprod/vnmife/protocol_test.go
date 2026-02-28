package vnmife_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"testing"

	"vn-mife/gofe/innerprod/vnmife"
)

func TestDecodeProtocolBytesHexDigest(t *testing.T) {
	digest := sha256.Sum256([]byte("query"))
	decoded, err := vnmife.DecodeProtocolBytes(hex.EncodeToString(digest[:]))
	if err != nil {
		t.Fatal(err)
	}
	if string(decoded) != string(digest[:]) {
		t.Fatalf("decoded %d bytes, want the 32-byte hex digest", len(decoded))
	}
}

func TestQueryDigestCanonicalAcrossJSONNumberForms(t *testing.T) {
	publicKey := base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	label := base64.StdEncoding.EncodeToString([]byte("label"))
	var numeric, stringified vnmife.Query
	if err := json.Unmarshal([]byte(`{"qid":"q-1","analystPublicKey":"`+publicKey+`","aggregatorPublicKey":"`+publicKey+`","weights":[[1,-2]],"clientIds":["provider"],"label":"`+label+`","counter":-1}`), &numeric); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(`{"counter":-1,"label":"`+label+`","clientIds":["provider"],"weights":[["1","-2"]],"aggregatorPublicKey":"`+publicKey+`","analystPublicKey":"`+publicKey+`","qid":"q-1"}`), &stringified); err != nil {
		t.Fatal(err)
	}
	digestNumeric, err := vnmife.QueryDigest(numeric)
	if err != nil {
		t.Fatal(err)
	}
	digestStringified, err := vnmife.QueryDigest(stringified)
	if err != nil {
		t.Fatal(err)
	}
	if string(digestNumeric) != string(digestStringified) {
		t.Fatal("equivalent query encodings produced different digests")
	}
	const expectedDigest = "d9cb428e0578a157851a03e56b2936b921fb72f7f8d494f2180b1f17d9070745"
	if got := hex.EncodeToString(digestNumeric); got != expectedDigest {
		t.Fatalf("canonical query digest changed: got %s, want %s", got, expectedDigest)
	}
	stringified.Counter++
	changed, err := vnmife.QueryDigest(stringified)
	if err != nil {
		t.Fatal(err)
	}
	if string(digestNumeric) == string(changed) {
		t.Fatal("changed query produced the same digest")
	}
}

func TestVerifyEnvelope(t *testing.T) {
	envelope, params := validEnvelope(t)
	result := vnmife.VerifyEnvelope(envelope, params)
	if !result.Valid {
		t.Fatalf("valid envelope rejected: %+v", result)
	}

	authorityOK, analystOK, aggregatorOK, err := vnmife.VerifyThreeSignatures(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if !authorityOK || !analystOK || !aggregatorOK {
		t.Fatal("valid role signatures rejected")
	}

	tampered := envelope
	tampered.Analyst.Message.Result = vnmife.NewInteger(big.NewInt(999))
	result = vnmife.VerifyEnvelope(tampered, params)
	if result.Valid || result.AnalystSignatureValid || result.CommitmentValid {
		t.Fatalf("tampered result accepted: %+v", result)
	}

	tampered = envelope
	tampered.Aggregator.Signature = append([]byte(nil), envelope.Analyst.Signature...)
	result = vnmife.VerifyEnvelope(tampered, params)
	if result.Valid || result.AggregatorSignatureValid {
		t.Fatalf("cross-role signature accepted: %+v", result)
	}

	tampered = envelope
	tampered.Authority.Message.QueryDigest = append([]byte(nil), envelope.Authority.Message.QueryDigest...)
	tampered.Authority.Message.QueryDigest[0] ^= 1
	result = vnmife.VerifyEnvelope(tampered, params)
	if result.Valid || result.QueryDigestValid || result.AuthoritySignatureValid {
		t.Fatalf("wrong query digest accepted: %+v", result)
	}
}

func TestVerifyEnvelopeWithDigestUsesCachedDigest(t *testing.T) {
	envelope, params := validEnvelope(t)
	cachedDigest := append([]byte(nil), envelope.Authority.Message.QueryDigest...)

	// The consumer has already hashed and cached the original query. Changing
	// a large-query field proves that the final fixed-size path does not encode
	// or hash the query again.
	envelope.Query.QID = "changed-after-cache"
	if result := vnmife.VerifyEnvelope(envelope, params); result.Valid || result.QueryDigestValid {
		t.Fatalf("full query verifier accepted a changed query: %+v", result)
	}
	if result := vnmife.VerifyEnvelopeWithDigest(envelope, cachedDigest, params); !result.Valid {
		t.Fatalf("cached-digest verifier unexpectedly rehashed the query: %+v", result)
	}
}

func BenchmarkVerifyThreeSignatures(b *testing.B) {
	// validEnvelope creates the Authority, Analyst, and Aggregator signatures
	// separately. Signature creation is setup and is therefore not timed here.
	envelope, _ := validEnvelope(b)
	authorityPublicKey, err := vnmife.DecodeEd25519PublicKey(envelope.AuthorityPublicKey)
	if err != nil {
		b.Fatal(err)
	}
	analystPublicKey, err := vnmife.DecodeEd25519PublicKey(envelope.Query.AnalystPublicKey)
	if err != nil {
		b.Fatal(err)
	}
	aggregatorPublicKey, err := vnmife.DecodeEd25519PublicKey(envelope.Query.AggregatorPublicKey)
	if err != nil {
		b.Fatal(err)
	}

	b.Run("Authority", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if !vnmife.VerifyAuthoritySignature(authorityPublicKey, envelope.Authority.Message, envelope.Authority.Signature) {
				b.Fatal("authority signature verification failed")
			}
		}
	})
	b.Run("Analyst", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if !vnmife.VerifyAnalystSignature(analystPublicKey, envelope.Analyst.Message, envelope.Analyst.Signature) {
				b.Fatal("analyst signature verification failed")
			}
		}
	})
	b.Run("Aggregator", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if !vnmife.VerifyAggregatorSignature(aggregatorPublicKey, envelope.Aggregator.Message, envelope.Aggregator.Signature) {
				b.Fatal("aggregator signature verification failed")
			}
		}
	})
	b.Run("Combined", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			authorityOK, analystOK, aggregatorOK, err := vnmife.VerifyThreeSignatures(envelope)
			if err != nil || !authorityOK || !analystOK || !aggregatorOK {
				b.Fatal("combined signature verification failed")
			}
		}
	})
}

func BenchmarkVerifyEnvelope(b *testing.B) {
	envelope, params := validEnvelope(b)
	digest, err := vnmife.QueryDigest(envelope.Query)
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if result := vnmife.VerifyEnvelopeWithDigest(envelope, digest, params); !result.Valid {
			b.Fatalf("envelope verification failed: %+v", result)
		}
	}
}

type testingTB interface {
	Helper()
	Fatal(...interface{})
}

func validEnvelope(tb testingTB) (vnmife.VerificationEnvelope, *vnmife.CommitParams) {
	tb.Helper()
	authorityPrivate := ed25519.NewKeyFromSeed(repeatedByte(1, ed25519.SeedSize))
	analystPrivate := ed25519.NewKeyFromSeed(repeatedByte(2, ed25519.SeedSize))
	aggregatorPrivate := ed25519.NewKeyFromSeed(repeatedByte(3, ed25519.SeedSize))
	authorityPublic := authorityPrivate.Public().(ed25519.PublicKey)
	analystPublic := analystPrivate.Public().(ed25519.PublicKey)
	aggregatorPublic := aggregatorPrivate.Public().(ed25519.PublicKey)

	query := vnmife.Query{
		QID:                 "query-1",
		AnalystPublicKey:    base64.StdEncoding.EncodeToString(analystPublic),
		AggregatorPublicKey: base64.StdEncoding.EncodeToString(aggregatorPublic),
		Weights: [][]vnmife.Integer{{
			vnmife.NewInteger(big.NewInt(3)),
			vnmife.NewInteger(big.NewInt(-2)),
		}},
		ClientIDs: []string{"provider-1"},
		Label:     base64.StdEncoding.EncodeToString([]byte("label")),
		Counter:   -1,
	}
	digest, err := vnmife.QueryDigest(query)
	if err != nil {
		tb.Fatal(err)
	}
	params, err := vnmife.NewDefaultCommitParams()
	if err != nil {
		tb.Fatal(err)
	}

	x := []*big.Int{big.NewInt(5), big.NewInt(7)}
	r := []*big.Int{big.NewInt(11), big.NewInt(13)}
	weights := []*big.Int{big.NewInt(3), big.NewInt(-2)}
	commitments := make([]*vnmife.Commitment, len(x))
	for i := range x {
		commitments[i], err = vnmife.CommitScalar(params, x[i], r[i])
		if err != nil {
			tb.Fatal(err)
		}
	}
	aggregated, err := vnmife.AddWeightedCommitments(params, commitments, weights)
	if err != nil {
		tb.Fatal(err)
	}
	noise := big.NewInt(4)
	rNoise := big.NewInt(17)
	noiseCommitment, err := vnmife.CommitScalar(params, noise, rNoise)
	if err != nil {
		tb.Fatal(err)
	}
	resultValue := new(big.Int).Add(noise, new(big.Int).Add(new(big.Int).Mul(weights[0], x[0]), new(big.Int).Mul(weights[1], x[1])))
	opening := new(big.Int).Add(rNoise, new(big.Int).Add(new(big.Int).Mul(weights[0], r[0]), new(big.Int).Mul(weights[1], r[1])))
	opening.Mod(opening, params.Order)

	authorityMessage := vnmife.AuthorityMessage{
		QueryDigest:     digest,
		FunctionalKey:   vnmife.NewInteger(big.NewInt(42)),
		Opening:         vnmife.NewInteger(opening),
		NoiseCommitment: noiseCommitment.Bytes,
	}
	analystMessage := vnmife.AnalystMessage{
		QueryDigest: digest,
		Result:      vnmife.NewInteger(resultValue),
	}
	aggregatorMessage := vnmife.AggregatorMessage{
		QueryDigest:          digest,
		AggregatedCommitment: aggregated.Bytes,
	}
	authoritySignature, err := vnmife.SignAuthority(authorityPrivate, authorityMessage)
	if err != nil {
		tb.Fatal(err)
	}
	analystSignature, err := vnmife.SignAnalyst(analystPrivate, analystMessage)
	if err != nil {
		tb.Fatal(err)
	}
	aggregatorSignature, err := vnmife.SignAggregator(aggregatorPrivate, aggregatorMessage)
	if err != nil {
		tb.Fatal(err)
	}

	return vnmife.VerificationEnvelope{
		Query:              query,
		AuthorityPublicKey: base64.StdEncoding.EncodeToString(authorityPublic),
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
	}, params
}

func repeatedByte(value byte, length int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = value
	}
	return out
}
