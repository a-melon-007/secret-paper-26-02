package vnmife

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

const (
	queryEncodingDomain  = "VN-MIFE/QUERY/v1"
	authoritySignDomain  = "VN-MIFE/AUTHORITY/v1"
	analystSignDomain    = "VN-MIFE/ANALYST/v1"
	aggregatorSignDomain = "VN-MIFE/AGGREGATOR/v1"
)

// Integer is an arbitrary-precision signed integer with a stable JSON form.
// It accepts both JSON integer literals and decimal strings, and emits a
// decimal string so values cannot be truncated by JSON consumers.
type Integer struct {
	n *big.Int
}

func NewInteger(n *big.Int) Integer {
	if n == nil {
		return Integer{}
	}
	return Integer{n: new(big.Int).Set(n)}
}

func (i Integer) BigInt() *big.Int {
	if i.n == nil {
		return nil
	}
	return new(big.Int).Set(i.n)
}

func (i Integer) String() string {
	if i.n == nil {
		return ""
	}
	return i.n.String()
}

func (i Integer) MarshalJSON() ([]byte, error) {
	if i.n == nil {
		return []byte("null"), nil
	}
	return json.Marshal(i.n.String())
}

func (i *Integer) UnmarshalJSON(raw []byte) error {
	if i == nil {
		return errors.New("cannot unmarshal integer into nil receiver")
	}
	raw = bytes.TrimSpace(raw)
	if bytes.Equal(raw, []byte("null")) {
		i.n = nil
		return nil
	}
	var value string
	if len(raw) > 0 && raw[0] == '"' {
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
	} else {
		value = string(raw)
	}
	n, ok := new(big.Int).SetString(value, 10)
	if !ok {
		return fmt.Errorf("invalid integer %q", value)
	}
	i.n = n
	return nil
}

// Query is the canonical, query-bound description shared by the consumer,
// analyst, aggregator, and authority. Label contains the base64 representation
// of the label bytes already present in ciphertext and commitment bundles.
type Query struct {
	QID                 string      `json:"qid"`
	AnalystPublicKey    string      `json:"analystPublicKey"`
	AggregatorPublicKey string      `json:"aggregatorPublicKey"`
	Weights             [][]Integer `json:"weights"`
	ClientIDs           []string    `json:"clientIds"`
	Label               string      `json:"label"`
	Counter             int64       `json:"counter"`
}

func (q Query) Validate() error {
	if q.QID == "" {
		return errors.New("qid must not be empty")
	}
	if q.AnalystPublicKey == "" {
		return errors.New("analystPublicKey must not be empty")
	}
	if q.AggregatorPublicKey == "" {
		return errors.New("aggregatorPublicKey must not be empty")
	}
	if len(q.ClientIDs) == 0 {
		return errors.New("clientIds must not be empty")
	}
	if len(q.Weights) != len(q.ClientIDs) {
		return fmt.Errorf("weights has %d rows, want %d", len(q.Weights), len(q.ClientIDs))
	}
	width := -1
	seen := make(map[string]struct{}, len(q.ClientIDs))
	for row := range q.Weights {
		if q.ClientIDs[row] == "" {
			return fmt.Errorf("clientIds[%d] must not be empty", row)
		}
		if _, ok := seen[q.ClientIDs[row]]; ok {
			return fmt.Errorf("client id %q appears multiple times", q.ClientIDs[row])
		}
		seen[q.ClientIDs[row]] = struct{}{}
		if len(q.Weights[row]) == 0 {
			return fmt.Errorf("weights[%d] must not be empty", row)
		}
		if width == -1 {
			width = len(q.Weights[row])
		} else if len(q.Weights[row]) != width {
			return fmt.Errorf("weights[%d] has length %d, want %d", row, len(q.Weights[row]), width)
		}
		for column := range q.Weights[row] {
			if q.Weights[row][column].n == nil {
				return fmt.Errorf("weights[%d][%d] is null", row, column)
			}
		}
	}
	if q.Label == "" {
		return errors.New("label must not be empty")
	}
	if _, err := q.LabelBytes(); err != nil {
		return err
	}
	return nil
}

func (q Query) LabelBytes() ([]byte, error) {
	label, err := base64.StdEncoding.DecodeString(q.Label)
	if err != nil {
		return nil, fmt.Errorf("label must be standard base64: %w", err)
	}
	if len(label) == 0 {
		return nil, errors.New("decoded label must not be empty")
	}
	return label, nil
}

func (q Query) WeightBigInts() [][]*big.Int {
	weights := make([][]*big.Int, len(q.Weights))
	for row := range q.Weights {
		weights[row] = make([]*big.Int, len(q.Weights[row]))
		for column := range q.Weights[row] {
			weights[row][column] = q.Weights[row][column].BigInt()
		}
	}
	return weights
}

// EncodeQuery returns an injective, versioned binary encoding independent of
// JSON object ordering and number formatting.
func EncodeQuery(q Query) ([]byte, error) {
	if err := q.Validate(); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	writeBytes(&out, []byte(queryEncodingDomain))
	writeString(&out, q.QID)
	writeString(&out, q.AnalystPublicKey)
	writeString(&out, q.AggregatorPublicKey)
	writeUint32(&out, len(q.Weights))
	for _, row := range q.Weights {
		writeUint32(&out, len(row))
		for _, weight := range row {
			writeInteger(&out, weight.n)
		}
	}
	writeUint32(&out, len(q.ClientIDs))
	for _, clientID := range q.ClientIDs {
		writeString(&out, clientID)
	}
	writeString(&out, q.Label)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(q.Counter))
	out.Write(counter[:])
	return out.Bytes(), nil
}

func QueryDigest(q Query) ([]byte, error) {
	encoded, err := EncodeQuery(q)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(encoded)
	return digest[:], nil
}

type AuthorityMessage struct {
	QueryDigest     []byte  `json:"queryDigest"`
	FunctionalKey   Integer `json:"functionalKey"`
	Opening         Integer `json:"opening"`
	NoiseCommitment []byte  `json:"noiseCommitment"`
}

type AnalystMessage struct {
	QueryDigest []byte  `json:"queryDigest"`
	Result      Integer `json:"result"`
}

type AggregatorMessage struct {
	QueryDigest          []byte `json:"queryDigest"`
	AggregatedCommitment []byte `json:"aggregatedCommitment"`
}

type SignedAuthorityMessage struct {
	Message   AuthorityMessage `json:"message"`
	Signature []byte           `json:"signature"`
}

type SignedAnalystMessage struct {
	Message   AnalystMessage `json:"message"`
	Signature []byte         `json:"signature"`
}

type SignedAggregatorMessage struct {
	Message   AggregatorMessage `json:"message"`
	Signature []byte            `json:"signature"`
}

type VerificationEnvelope struct {
	Query              Query                   `json:"query"`
	AuthorityPublicKey string                  `json:"authorityPublicKey"`
	Authority          SignedAuthorityMessage  `json:"authority"`
	Analyst            SignedAnalystMessage    `json:"analyst"`
	Aggregator         SignedAggregatorMessage `json:"aggregator"`
}

type VerificationResult struct {
	Valid                    bool   `json:"valid"`
	QueryDigestValid         bool   `json:"queryDigestValid"`
	AuthoritySignatureValid  bool   `json:"authoritySignatureValid"`
	AnalystSignatureValid    bool   `json:"analystSignatureValid"`
	AggregatorSignatureValid bool   `json:"aggregatorSignatureValid"`
	CommitmentValid          bool   `json:"commitmentValid"`
	Error                    string `json:"error,omitempty"`
}

func EncodeAuthorityMessage(message AuthorityMessage) ([]byte, error) {
	if err := validateDigest(message.QueryDigest); err != nil {
		return nil, err
	}
	if message.FunctionalKey.n == nil {
		return nil, errors.New("functionalKey is missing")
	}
	if message.Opening.n == nil {
		return nil, errors.New("opening is missing")
	}
	if len(message.NoiseCommitment) != 32 {
		return nil, errors.New("noiseCommitment must contain 32 bytes")
	}
	var out bytes.Buffer
	writeBytes(&out, []byte(authoritySignDomain))
	writeBytes(&out, message.QueryDigest)
	writeInteger(&out, message.FunctionalKey.n)
	writeInteger(&out, message.Opening.n)
	writeBytes(&out, message.NoiseCommitment)
	return out.Bytes(), nil
}

func EncodeAnalystMessage(message AnalystMessage) ([]byte, error) {
	if err := validateDigest(message.QueryDigest); err != nil {
		return nil, err
	}
	if message.Result.n == nil {
		return nil, errors.New("result is missing")
	}
	var out bytes.Buffer
	writeBytes(&out, []byte(analystSignDomain))
	writeBytes(&out, message.QueryDigest)
	writeInteger(&out, message.Result.n)
	return out.Bytes(), nil
}

func EncodeAggregatorMessage(message AggregatorMessage) ([]byte, error) {
	if err := validateDigest(message.QueryDigest); err != nil {
		return nil, err
	}
	if len(message.AggregatedCommitment) != 32 {
		return nil, errors.New("aggregatedCommitment must contain 32 bytes")
	}
	var out bytes.Buffer
	writeBytes(&out, []byte(aggregatorSignDomain))
	writeBytes(&out, message.QueryDigest)
	writeBytes(&out, message.AggregatedCommitment)
	return out.Bytes(), nil
}

func SignAuthority(privateKey ed25519.PrivateKey, message AuthorityMessage) ([]byte, error) {
	encoded, err := EncodeAuthorityMessage(message)
	if err != nil {
		return nil, err
	}
	return signEncoded(privateKey, encoded)
}

func SignAnalyst(privateKey ed25519.PrivateKey, message AnalystMessage) ([]byte, error) {
	encoded, err := EncodeAnalystMessage(message)
	if err != nil {
		return nil, err
	}
	return signEncoded(privateKey, encoded)
}

func SignAggregator(privateKey ed25519.PrivateKey, message AggregatorMessage) ([]byte, error) {
	encoded, err := EncodeAggregatorMessage(message)
	if err != nil {
		return nil, err
	}
	return signEncoded(privateKey, encoded)
}

func VerifyAuthoritySignature(publicKey ed25519.PublicKey, message AuthorityMessage, signature []byte) bool {
	encoded, err := EncodeAuthorityMessage(message)
	return err == nil && len(publicKey) == ed25519.PublicKeySize && ed25519.Verify(publicKey, encoded, signature)
}

func VerifyAnalystSignature(publicKey ed25519.PublicKey, message AnalystMessage, signature []byte) bool {
	encoded, err := EncodeAnalystMessage(message)
	return err == nil && len(publicKey) == ed25519.PublicKeySize && ed25519.Verify(publicKey, encoded, signature)
}

func VerifyAggregatorSignature(publicKey ed25519.PublicKey, message AggregatorMessage, signature []byte) bool {
	encoded, err := EncodeAggregatorMessage(message)
	return err == nil && len(publicKey) == ed25519.PublicKeySize && ed25519.Verify(publicKey, encoded, signature)
}

// VerifyThreeSignatures executes the fixed-size signature part of ComVerify.
// Benchmarks call this function directly, while the CLI calls VerifyEnvelope.
func VerifyThreeSignatures(envelope VerificationEnvelope) (bool, bool, bool, error) {
	authorityKey, err := DecodeEd25519PublicKey(envelope.AuthorityPublicKey)
	if err != nil {
		return false, false, false, fmt.Errorf("authority public key: %w", err)
	}
	analystKey, err := DecodeEd25519PublicKey(envelope.Query.AnalystPublicKey)
	if err != nil {
		return false, false, false, fmt.Errorf("analyst public key: %w", err)
	}
	aggregatorKey, err := DecodeEd25519PublicKey(envelope.Query.AggregatorPublicKey)
	if err != nil {
		return false, false, false, fmt.Errorf("aggregator public key: %w", err)
	}
	return VerifyAuthoritySignature(authorityKey, envelope.Authority.Message, envelope.Authority.Signature),
		VerifyAnalystSignature(analystKey, envelope.Analyst.Message, envelope.Analyst.Signature),
		VerifyAggregatorSignature(aggregatorKey, envelope.Aggregator.Message, envelope.Aggregator.Signature), nil
}

// VerifyEnvelope verifies the query binding, all three role-bound signatures,
// and the final Pedersen commitment equation. Pending-query state remains the
// responsibility of the stateful consumer.
func VerifyEnvelope(envelope VerificationEnvelope, params *CommitParams) VerificationResult {
	digest, err := QueryDigest(envelope.Query)
	if err != nil {
		return VerificationResult{Error: err.Error()}
	}
	return VerifyEnvelopeWithDigest(envelope, digest, params)
}

// VerifyEnvelopeWithDigest performs the fixed-size ComVerify path using the
// query digest already cached by the consumer. This avoids re-encoding a large
// query during final verification and is the function used by benchmarks.
func VerifyEnvelopeWithDigest(envelope VerificationEnvelope, digest []byte, params *CommitParams) VerificationResult {
	result := VerificationResult{}
	if err := validateDigest(digest); err != nil {
		result.Error = err.Error()
		return result
	}
	result.QueryDigestValid = bytes.Equal(digest, envelope.Authority.Message.QueryDigest) &&
		bytes.Equal(digest, envelope.Analyst.Message.QueryDigest) &&
		bytes.Equal(digest, envelope.Aggregator.Message.QueryDigest)

	authorityValid, analystValid, aggregatorValid, signatureErr := VerifyThreeSignatures(envelope)
	if signatureErr != nil {
		result.Error = signatureErr.Error()
	} else {
		result.AuthoritySignatureValid = authorityValid
		result.AnalystSignatureValid = analystValid
		result.AggregatorSignatureValid = aggregatorValid
	}

	if params == nil {
		if result.Error == "" {
			result.Error = "commitment parameters are missing"
		}
	} else {
		combined, combineErr := AddCommitments(params, []*Commitment{
			{Bytes: envelope.Aggregator.Message.AggregatedCommitment},
			{Bytes: envelope.Authority.Message.NoiseCommitment},
		})
		if combineErr != nil {
			if result.Error == "" {
				result.Error = combineErr.Error()
			}
		} else {
			commitmentValid, verifyErr := VerifyOpen(params, combined, envelope.Analyst.Message.Result.BigInt(), envelope.Authority.Message.Opening.BigInt())
			if verifyErr != nil {
				if result.Error == "" {
					result.Error = verifyErr.Error()
				}
			} else {
				result.CommitmentValid = commitmentValid
			}
		}
	}

	result.Valid = result.QueryDigestValid && result.AuthoritySignatureValid && result.AnalystSignatureValid && result.AggregatorSignatureValid && result.CommitmentValid
	if !result.Valid && result.Error == "" {
		result.Error = "verification failed"
	}
	return result
}

func DecodeEd25519PublicKey(encoded string) (ed25519.PublicKey, error) {
	decoded, err := decodeFixedKey(encoded, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(decoded), nil
}

func DecodeEd25519PrivateKey(encoded string) (ed25519.PrivateKey, error) {
	if decoded, err := decodeFixedKey(encoded, ed25519.PrivateKeySize); err == nil {
		return ed25519.PrivateKey(decoded), nil
	}
	seed, err := decodeFixedKey(encoded, ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("secret key must encode a %d-byte Ed25519 seed or %d-byte private key", ed25519.SeedSize, ed25519.PrivateKeySize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func DecodeProtocolBytes(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, errors.New("encoded value is empty")
	}
	// A SHA-256 digest is commonly supplied as exactly 64 hexadecimal
	// characters. Prefer that unambiguous form before trying base64.
	if len(encoded) == 64 {
		if decoded, err := hex.DecodeString(encoded); err == nil {
			return decoded, nil
		}
	}
	for _, decoder := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding, base64.URLEncoding} {
		if decoded, err := decoder.DecodeString(encoded); err == nil {
			return decoded, nil
		}
	}
	decoded, err := hex.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("value is neither base64 nor hexadecimal")
	}
	return decoded, nil
}

func signEncoded(privateKey ed25519.PrivateKey, encoded []byte) ([]byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(privateKey))
	}
	return ed25519.Sign(privateKey, encoded), nil
}

func decodeFixedKey(encoded string, expectedLength int) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	encoded = strings.TrimPrefix(encoded, "ed25519:")
	if encoded == "" {
		return nil, errors.New("key is empty")
	}
	decoders := []func(string) ([]byte, error){
		base64.StdEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
		base64.URLEncoding.DecodeString,
		hex.DecodeString,
	}
	for _, decode := range decoders {
		decoded, err := decode(encoded)
		if err == nil && len(decoded) == expectedLength {
			return decoded, nil
		}
	}
	return nil, fmt.Errorf("key does not encode %d bytes", expectedLength)
}

func validateDigest(digest []byte) error {
	if len(digest) != sha256.Size {
		return fmt.Errorf("queryDigest must contain %d bytes", sha256.Size)
	}
	return nil
}

func writeString(out *bytes.Buffer, value string) {
	writeBytes(out, []byte(value))
}

func writeBytes(out *bytes.Buffer, value []byte) {
	writeUint32(out, len(value))
	out.Write(value)
}

func writeUint32(out *bytes.Buffer, value int) {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], uint32(value))
	out.Write(encoded[:])
}

func writeInteger(out *bytes.Buffer, value *big.Int) {
	if value.Sign() == 0 {
		out.WriteByte(0)
		writeUint32(out, 0)
		return
	}
	if value.Sign() > 0 {
		out.WriteByte(1)
	} else {
		out.WriteByte(2)
	}
	magnitude := new(big.Int).Abs(new(big.Int).Set(value)).Bytes()
	writeBytes(out, magnitude)
}
