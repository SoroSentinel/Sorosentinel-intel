package homedomain

import "github.com/SoroSentinel/Sorosentinel-intel/internal/tomldoc"

// This detector only needs the SEP-1 `[[CURRENCIES]]` list, so it reads the
// shared subset reader in internal/tomldoc (also used by cmd/toml-lint) and
// keeps its local view of the fields it compares. Any input the reader cannot
// tokenize is a parse error, which Detect reports as `unparsable`, never as
// "listed".

// currency holds the SEP-1 fields the detector reads. A field that is
// present with a non-string type marks the entry as bad.
type currency struct {
	code, issuer, codeTemplate, link string
	bad                              bool
}

// parseCurrencies returns the `[[CURRENCIES]]` entries of a stellar.toml, in
// file order. Both the array-of-tables form and a root-level
// `CURRENCIES = [{...}]` array are read.
func parseCurrencies(b []byte) ([]currency, error) {
	doc, err := tomldoc.Parse(b)
	if err != nil {
		return nil, err
	}
	out := make([]currency, 0, len(doc.Currencies))
	for _, c := range doc.Currencies {
		out = append(out, currency{code: c.Code, issuer: c.Issuer, codeTemplate: c.CodeTemplate, link: c.Link, bad: c.Bad})
	}
	return out, nil
}
