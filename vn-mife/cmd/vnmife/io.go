package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

func ensureCipherBundleMetadata(bundle ciphertextBundle, session string, clientIDs []string, params jsonParams, label []byte, counter uint64) error {
	if bundle.Session != session {
		return fmt.Errorf("session mismatch in ciphertext bundle")
	}
	if !slices.Equal(bundle.ClientIDs, clientIDs) {
		return fmt.Errorf("client-ids mismatch in ciphertext bundle")
	}
	if bundle.Counter != counter {
		return fmt.Errorf("counter mismatch in ciphertext bundle")
	}
	if !slices.Equal(bundle.Label, label) {
		return fmt.Errorf("label mismatch in ciphertext bundle")
	}

	wantParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	gotParams, err := json.Marshal(bundle.Params)
	if err != nil {
		return err
	}
	if string(wantParams) != string(gotParams) {
		return fmt.Errorf("parameter mismatch in ciphertext bundle")
	}
	return nil
}

func ensureCommitmentBundleMetadata(bundle commitmentBundle, session string, clientIDs []string, params jsonParams, label []byte, counter uint64) error {
	if bundle.Session != session {
		return fmt.Errorf("session mismatch in commitment bundle")
	}
	if !slices.Equal(bundle.ClientIDs, clientIDs) {
		return fmt.Errorf("client-ids mismatch in commitment bundle")
	}
	if bundle.Counter != counter {
		return fmt.Errorf("counter mismatch in commitment bundle")
	}
	if !slices.Equal(bundle.Label, label) {
		return fmt.Errorf("label mismatch in commitment bundle")
	}

	wantParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	gotParams, err := json.Marshal(bundle.Params)
	if err != nil {
		return err
	}
	if string(wantParams) != string(gotParams) {
		return fmt.Errorf("parameter mismatch in commitment bundle")
	}
	return nil
}

func ensureMatchingMetadata(bundle ciphertextBundle, keyFile functionalKeyFile) error {
	if bundle.Session != keyFile.Session {
		return fmt.Errorf("session mismatch between ciphertexts and functional key")
	}
	if !slices.Equal(bundle.ClientIDs, keyFile.ClientIDs) {
		return fmt.Errorf("client-ids mismatch between ciphertexts and functional key")
	}
	if bundle.Counter != keyFile.Counter {
		return fmt.Errorf("counter mismatch between ciphertexts and functional key")
	}
	if !slices.Equal(bundle.Label, keyFile.Label) {
		return fmt.Errorf("label mismatch between ciphertexts and functional key")
	}

	bundleParams, err := json.Marshal(bundle.Params)
	if err != nil {
		return err
	}
	keyParams, err := json.Marshal(keyFile.Params)
	if err != nil {
		return err
	}
	if string(bundleParams) != string(keyParams) {
		return fmt.Errorf("parameter mismatch between ciphertexts and functional key")
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readJSONFile(path string, dest interface{}) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := json.Unmarshal(raw, dest); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

func writeJSONFile(path string, value interface{}) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create parent dir for %s: %w", path, err)
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func exitf(format string, args ...interface{}) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
