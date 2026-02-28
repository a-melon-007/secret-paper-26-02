package main

import (
	"encoding/json"
	"fmt"
	"math/big"
	"os"

	"vn-mife/gofe/data"
)

func parseClientIDs(raw string) ([]string, error) {
	var clientIDs []string
	if err := json.Unmarshal([]byte(raw), &clientIDs); err != nil {
		return nil, fmt.Errorf("parse --client-ids: %w", err)
	}
	if len(clientIDs) == 0 {
		return nil, fmt.Errorf("client-ids must not be empty")
	}

	seen := make(map[string]struct{}, len(clientIDs))
	for i, clientID := range clientIDs {
		if clientID == "" {
			return nil, fmt.Errorf("client-ids[%d] is empty", i)
		}
		if _, ok := seen[clientID]; ok {
			return nil, fmt.Errorf("client-id %q appears multiple times", clientID)
		}
		seen[clientID] = struct{}{}
	}
	return clientIDs, nil
}

func loadJSONInput(inlineValue string, filePath string, inlineFlag string, fileFlag string) (string, error) {
	hasInline := inlineValue != ""
	hasFile := filePath != ""

	switch {
	case hasInline && hasFile:
		return "", fmt.Errorf("%s and %s are mutually exclusive", inlineFlag, fileFlag)
	case hasInline:
		return inlineValue, nil
	case hasFile:
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", filePath, err)
		}
		return string(raw), nil
	default:
		return "", fmt.Errorf("either %s or %s is required", inlineFlag, fileFlag)
	}
}

func parseMatrix(raw string) (data.Matrix, error) {
	var decoded [][]bigIntValue
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		return nil, err
	}
	if len(decoded) == 0 {
		return nil, fmt.Errorf("matrix must not be empty")
	}

	matrix := make(data.Matrix, len(decoded))
	width := -1
	for i, row := range decoded {
		if len(row) == 0 {
			return nil, fmt.Errorf("row %d must not be empty", i)
		}
		if width == -1 {
			width = len(row)
		}
		if len(row) != width {
			return nil, fmt.Errorf("row %d has length %d, want %d", i, len(row), width)
		}

		vec := make(data.Vector, len(row))
		for j, entry := range row {
			if entry.value == nil {
				return nil, fmt.Errorf("entry [%d][%d] is empty", i, j)
			}
			vec[j] = new(big.Int).Set(entry.value)
		}
		matrix[i] = vec
	}

	return matrix, nil
}

func parseVector(raw string) (data.Vector, error) {
	var decoded []bigIntValue
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		return nil, err
	}
	if len(decoded) == 0 {
		return nil, fmt.Errorf("vector must not be empty")
	}

	vec := make(data.Vector, len(decoded))
	for i, entry := range decoded {
		if entry.value == nil {
			return nil, fmt.Errorf("entry [%d] is empty", i)
		}
		vec[i] = new(big.Int).Set(entry.value)
	}
	return vec, nil
}

func parseStringVector(raw []string) (data.Vector, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("ciphertext vector must not be empty")
	}
	vec := make(data.Vector, len(raw))
	for i, entry := range raw {
		n, ok := new(big.Int).SetString(entry, 10)
		if !ok {
			return nil, fmt.Errorf("invalid ciphertext entry [%d]", i)
		}
		vec[i] = n
	}
	return vec, nil
}

func parseBigIntString(raw string, name string) (*big.Int, error) {
	if raw == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	n, ok := new(big.Int).SetString(raw, 10)
	if !ok {
		return nil, fmt.Errorf("invalid %s value %q", name, raw)
	}
	if n.Sign() < 0 {
		return nil, fmt.Errorf("%s must be >= 0", name)
	}
	return n, nil
}
