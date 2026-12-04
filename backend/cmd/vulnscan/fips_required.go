//go:build telesis_fips

package main

import (
	"crypto/fips140"
	"fmt"
	"os"
)

func init() {
	if !fips140.Enabled() || fips140.Version() != "v1.0.0" {
		fmt.Fprintln(os.Stderr, "vulnscan requires Go Cryptographic Module v1.0.0 in FIPS mode")
		os.Exit(1)
	}
}
