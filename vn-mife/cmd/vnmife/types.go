package main

import (
	"encoding/json"
	"fmt"
	"math/big"

	"vn-mife/gofe/innerprod/vnmife"
)

type bigIntValue struct {
	value *big.Int
}

func (b bigIntValue) MarshalJSON() ([]byte, error) {
	if b.value == nil {
		return []byte("null"), nil
	}
	return json.Marshal(b.value.String())
}

func (b *bigIntValue) UnmarshalJSON(raw []byte) error {
	var asString string
	if err := json.Unmarshal(raw, &asString); err == nil {
		n, ok := new(big.Int).SetString(asString, 10)
		if !ok {
			return fmt.Errorf("invalid integer string %q", asString)
		}
		b.value = n
		return nil
	}

	var asNumber json.Number
	if err := json.Unmarshal(raw, &asNumber); err != nil {
		return fmt.Errorf("expected integer value: %w", err)
	}

	n, ok := new(big.Int).SetString(asNumber.String(), 10)
	if !ok {
		return fmt.Errorf("invalid integer %q", asNumber.String())
	}
	b.value = n
	return nil
}

type authorityState struct {
	VecLen  int               `json:"vec_len"`
	BoundX  bigIntValue       `json:"bound_x"`
	BoundY  bigIntValue       `json:"bound_y"`
	BoundN  bigIntValue       `json:"bound_n"`
	Clients map[string][]byte `json:"clients"`
}

type clientKeyFile struct {
	ClientID string      `json:"client_id"`
	VecLen   int         `json:"vec_len"`
	BoundX   bigIntValue `json:"bound_x"`
	BoundY   bigIntValue `json:"bound_y"`
	BoundN   bigIntValue `json:"bound_n"`
	Key      []byte      `json:"key"`
}

type jsonCommitParams struct {
	G         []byte      `json:"g"`
	H         []byte      `json:"h"`
	Order     bigIntValue `json:"order"`
	DomainSep []byte      `json:"domain_sep"`
}

type jsonParams struct {
	NumClients   int               `json:"num_clients"`
	VecLen       int               `json:"vec_len"`
	BoundX       bigIntValue       `json:"bound_x"`
	BoundY       bigIntValue       `json:"bound_y"`
	BoundN       bigIntValue       `json:"bound_n"`
	ModulusL     bigIntValue       `json:"modulus_l"`
	Lambda       int               `json:"lambda"`
	ZetaBytes    int               `json:"zeta_bytes"`
	Counter      uint64            `json:"counter"`
	CommitParams *jsonCommitParams `json:"commit_params,omitempty"`
}

func (p jsonParams) toParams() (*vnmife.Params, error) {
	if p.BoundX.value == nil || p.BoundY.value == nil || p.BoundN.value == nil || p.ModulusL.value == nil {
		return nil, fmt.Errorf("params are incomplete")
	}

	params := &vnmife.Params{
		NumClients: p.NumClients,
		VecLen:     p.VecLen,
		BoundX:     new(big.Int).Set(p.BoundX.value),
		BoundY:     new(big.Int).Set(p.BoundY.value),
		BoundN:     new(big.Int).Set(p.BoundN.value),
		ModulusL:   new(big.Int).Set(p.ModulusL.value),
		Lambda:     p.Lambda,
		ZetaBytes:  p.ZetaBytes,
		Counter:    p.Counter,
	}

	if p.CommitParams != nil {
		if p.CommitParams.Order.value == nil {
			return nil, fmt.Errorf("commit params order is missing")
		}
		params.CommitParams = &vnmife.CommitParams{
			G:         append([]byte(nil), p.CommitParams.G...),
			H:         append([]byte(nil), p.CommitParams.H...),
			Order:     new(big.Int).Set(p.CommitParams.Order.value),
			DomainSep: append([]byte(nil), p.CommitParams.DomainSep...),
		}
	}

	return params, nil
}

type ciphertextEntry struct {
	ClientID   string   `json:"client_id"`
	Ciphertext []string `json:"ciphertext"`
}

type ciphertextBundle struct {
	Session     string            `json:"session"`
	ClientIDs   []string          `json:"client_ids"`
	Params      jsonParams        `json:"params"`
	Label       []byte            `json:"label"`
	Counter     uint64            `json:"counter"`
	Ciphertexts []ciphertextEntry `json:"ciphertexts"`
}

type commitmentEntry struct {
	ClientID    string   `json:"client_id"`
	Commitments [][]byte `json:"commitments"`
}

type commitmentBundle struct {
	Session     string            `json:"session"`
	ClientIDs   []string          `json:"client_ids"`
	Params      jsonParams        `json:"params"`
	Label       []byte            `json:"label"`
	Counter     uint64            `json:"counter"`
	Commitments []commitmentEntry `json:"commitments"`
}

type functionalKeyFile struct {
	Session       string      `json:"session"`
	ClientIDs     []string    `json:"client_ids"`
	Params        jsonParams  `json:"params"`
	Label         []byte      `json:"label"`
	Counter       uint64      `json:"counter"`
	FunctionalKey bigIntValue `json:"functional_key"`
}

// authorityMaterialFile retains the metadata expected by decrypt while
// promoting AuthorityMessage's camelCase fields for signing and transport.
type authorityMaterialFile struct {
	Session   string     `json:"session"`
	ClientIDs []string   `json:"client_ids"`
	Params    jsonParams `json:"params"`
	Label     []byte     `json:"label"`
	Counter   uint64     `json:"counter"`
	vnmife.AuthorityMessage
}

type queryDigestOutput struct {
	QueryDigest []byte `json:"queryDigest"`
}

type signatureOutput struct {
	Signature []byte `json:"signature"`
}
