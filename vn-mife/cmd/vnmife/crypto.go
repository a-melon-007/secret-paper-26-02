package main

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"

	"vn-mife/gofe/data"
	"vn-mife/gofe/innerprod/vnmife"
)

func loadOrInitAuthority(path string, vecLen int, boundXRaw, boundYRaw, boundNRaw string) (*authorityState, error) {
	if fileExists(path) {
		var state authorityState
		if err := readJSONFile(path, &state); err != nil {
			return nil, err
		}
		if vecLen != 0 && vecLen != state.VecLen {
			return nil, fmt.Errorf("vec-len %d does not match existing authority vec-len %d", vecLen, state.VecLen)
		}
		if err := compareOptionalBound(boundXRaw, state.BoundX.value, "bound-x"); err != nil {
			return nil, err
		}
		if err := compareOptionalBound(boundYRaw, state.BoundY.value, "bound-y"); err != nil {
			return nil, err
		}
		if err := compareOptionalBound(boundNRaw, state.BoundN.value, "bound-n"); err != nil {
			return nil, err
		}
		return &state, nil
	}

	if vecLen <= 0 {
		return nil, fmt.Errorf("vec-len must be > 0 when creating a new authority")
	}
	bx, err := parseBigIntString(boundXRaw, "bound-x")
	if err != nil {
		return nil, err
	}
	by, err := parseBigIntString(boundYRaw, "bound-y")
	if err != nil {
		return nil, err
	}
	bn, err := parseBigIntString(boundNRaw, "bound-n")
	if err != nil {
		return nil, err
	}

	return &authorityState{
		VecLen:  vecLen,
		BoundX:  bigIntValue{value: bx},
		BoundY:  bigIntValue{value: by},
		BoundN:  bigIntValue{value: bn},
		Clients: make(map[string][]byte),
	}, nil
}

func buildParams(numClients, vecLen int, boundX, boundY, boundN *big.Int) (*vnmife.Params, error) {
	fe := vnmife.NewOTPRF(
		numClients,
		vecLen,
		new(big.Int).Set(boundX),
		new(big.Int).Set(boundY),
		new(big.Int).Set(boundN),
	)
	commitParams, err := vnmife.NewDefaultCommitParams()
	if err != nil {
		return nil, err
	}
	fe.Params.CommitParams = commitParams
	if err := vnmife.CheckResultBoundAgainstCommitGroup(fe.Params); err != nil {
		return nil, err
	}
	return fe.Params, nil
}

func deriveSessionMetadata(session string, clientIDs []string) ([]byte, uint64) {
	material := session + "\x00" + strings.Join(clientIDs, "\x00")
	sum := sha256.Sum256([]byte(material))
	label := append([]byte(nil), sum[:16]...)
	counter := binary.BigEndian.Uint64(sum[16:24])
	if counter == 0 {
		counter = 1
	}
	return label, counter
}

func bundleToOrderedCiphertexts(bundle ciphertextBundle) ([]data.Vector, error) {
	index := make(map[string]data.Vector, len(bundle.Ciphertexts))
	for _, entry := range bundle.Ciphertexts {
		if _, exists := index[entry.ClientID]; exists {
			return nil, fmt.Errorf("ciphertext for client-id %q appears multiple times", entry.ClientID)
		}
		vec, err := parseStringVector(entry.Ciphertext)
		if err != nil {
			return nil, fmt.Errorf("client-id %q: %w", entry.ClientID, err)
		}
		index[entry.ClientID] = vec
	}

	out := make([]data.Vector, len(bundle.ClientIDs))
	for i, clientID := range bundle.ClientIDs {
		vec, ok := index[clientID]
		if !ok {
			return nil, fmt.Errorf("missing ciphertext for client-id %q", clientID)
		}
		out[i] = vec
	}
	return out, nil
}

func vectorToStrings(v data.Vector) []string {
	out := make([]string, len(v))
	for i, val := range v {
		out[i] = val.String()
	}
	return out
}

func compareOptionalBound(raw string, existing *big.Int, name string) error {
	if raw == "" {
		return nil
	}
	parsed, err := parseBigIntString(raw, name)
	if err != nil {
		return err
	}
	if parsed.Cmp(existing) != 0 {
		return fmt.Errorf("%s %s does not match existing authority %s", name, parsed.String(), existing.String())
	}
	return nil
}

func copyBigIntValue(v bigIntValue) bigIntValue {
	if v.value == nil {
		return bigIntValue{}
	}
	return bigIntValue{value: new(big.Int).Set(v.value)}
}

func paramsToJSON(p *vnmife.Params) jsonParams {
	var commitParams *jsonCommitParams
	if p.CommitParams != nil {
		commitParams = &jsonCommitParams{
			G:         append([]byte(nil), p.CommitParams.G...),
			H:         append([]byte(nil), p.CommitParams.H...),
			Order:     bigIntValue{value: new(big.Int).Set(p.CommitParams.Order)},
			DomainSep: append([]byte(nil), p.CommitParams.DomainSep...),
		}
	}

	return jsonParams{
		NumClients:   p.NumClients,
		VecLen:       p.VecLen,
		BoundX:       bigIntValue{value: new(big.Int).Set(p.BoundX)},
		BoundY:       bigIntValue{value: new(big.Int).Set(p.BoundY)},
		BoundN:       bigIntValue{value: new(big.Int).Set(p.BoundN)},
		ModulusL:     bigIntValue{value: new(big.Int).Set(p.ModulusL)},
		Lambda:       p.Lambda,
		ZetaBytes:    p.ZetaBytes,
		Counter:      p.Counter,
		CommitParams: commitParams,
	}
}
