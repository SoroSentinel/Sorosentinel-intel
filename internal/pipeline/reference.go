package pipeline

import (
	"fmt"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/detectors/assetlookalike"
)

// LoadReference reads a reviewed reference-asset file
// (config/reference-assets.<network>.json): a JSON object mapping each
// reference code to its known issuers, e.g. {"USDC": ["G..."], "XLM": []}.
// Duplicate codes, duplicate (code, issuer) pairs, malformed StrKeys,
// unknown shapes and trailing data are errors.
func LoadReference(path string) (*assetlookalike.Reference, error) {
	ref, err := assetlookalike.LoadReference(path)
	if err != nil {
		return nil, fmt.Errorf("pipeline: reference file: %w", err)
	}
	return ref, nil
}
