package tomldoc

import (
	"errors"
	"strings"
	"testing"
)

func TestParseRootFields(t *testing.T) {
	doc, err := Parse([]byte(`
# leading comment
VERSION = "2.0.0"
NETWORK_PASSPHRASE = "Public Global Stellar Network ; September 2015"
ACCOUNTS = [
  "GD5DJQDDBKGAYNEAXU562HYGOOSYAEOO6AS53PZXBOZGCP5M2OPGMZV3",
  "GAENZLGHJGJRCMX5VCHOLHQXU3EMCU5XWDNU4BGGJFNLI2EL354IVBK7",
]
SIGNING_KEY = "GBBHQ7H4V6RRORKYLHTCAWP6MOHNORRFJSDPXDFYDGJB2LPZUFPXUEW3"

[DOCUMENTATION]
ORG_NAME = "Example"
NETWORK_PASSPHRASE = "ignored: not a root key"

[[CURRENCIES]]
code = "USDC"
issuer = "GAOO3LWBC4XF6VWRP5ESJ6IBHAISVJMSBTALHOQM2EZG7Q477UWA6L7U"
`))
	if err != nil {
		t.Fatal(err)
	}
	if doc.NetworkPassphrase != "Public Global Stellar Network ; September 2015" || doc.NetworkPassphraseBad {
		t.Fatalf("passphrase = %q, bad = %v", doc.NetworkPassphrase, doc.NetworkPassphraseBad)
	}
	if len(doc.Accounts) != 2 || doc.Accounts[0][0] != 'G' || doc.AccountsBad {
		t.Fatalf("accounts = %v, bad = %v", doc.Accounts, doc.AccountsBad)
	}
	if len(doc.Currencies) != 1 || doc.Currencies[0].Code != "USDC" || doc.Currencies[0].Bad {
		t.Fatalf("currencies = %+v", doc.Currencies)
	}
}

func TestParseWrongTypes(t *testing.T) {
	doc, err := Parse([]byte(`
NETWORK_PASSPHRASE = 12
ACCOUNTS = "GAAAA"
[[CURRENCIES]]
code = 1
issuer = "GAOO3LWBC4XF6VWRP5ESJ6IBHAISVJMSBTALHOQM2EZG7Q477UWA6L7U"
`))
	if err != nil {
		t.Fatal(err)
	}
	if !doc.NetworkPassphraseBad || doc.NetworkPassphrase != "" {
		t.Errorf("passphrase bad = %v, value = %q", doc.NetworkPassphraseBad, doc.NetworkPassphrase)
	}
	if !doc.AccountsBad || len(doc.Accounts) != 0 {
		t.Errorf("accounts bad = %v, value = %v", doc.AccountsBad, doc.Accounts)
	}
	if len(doc.Currencies) != 1 || !doc.Currencies[0].Bad {
		t.Errorf("currencies = %+v", doc.Currencies)
	}
}

func TestParseEmptyAndComments(t *testing.T) {
	for name, body := range map[string]string{
		"empty":         "",
		"comments only": "# a\n\n   # b\n",
		"whitespace":    " \t\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			doc, err := Parse([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			if len(doc.Currencies) != 0 || doc.Accounts != nil || doc.NetworkPassphrase != "" {
				t.Fatalf("doc = %+v", doc)
			}
		})
	}
}

func TestParseHostile(t *testing.T) {
	for name, body := range map[string]string{
		"control byte":          "VERSION = \"a\x01b\"",
		"lone CR":               "a = 1\rb = 2",
		"invalid utf8":          "a = \"\xff\"",
		"unterminated array":    "ACCOUNTS = [\"G",
		"deep arrays":           "x = " + strings.Repeat("[", 10000) + strings.Repeat("]", 10000),
		"too many accounts":     "ACCOUNTS = [" + strings.Repeat("\"G\",", maxAccounts+1) + "]",
		"header garbage":        "[[CURRENCIES]] x",
		"duplicate key":         "NETWORK_PASSPHRASE = \"a\"\nNETWORK_PASSPHRASE = \"b\"",
		"dup table":             "[a]\n[a]",
		"escape above max rune": `x = "\UFFFFFFFF"`,
		"escape past rune":      `x = "\U00110000"`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse([]byte(body)); !errors.Is(err, ErrSyntax) {
				t.Fatalf("want ErrSyntax, got %v", err)
			}
		})
	}
}

// FuzzParse checks the reader never panics on hostile input and always answers
// with either a Doc or ErrSyntax. Run with: go test -fuzz=FuzzParse ./internal/tomldoc
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"",
		"NETWORK_PASSPHRASE = \"x\"",
		"ACCOUNTS = [\"G\"]",
		"[[CURRENCIES]]\ncode = \"USDC\"\nissuer = \"G\"\n",
		"ACCOUNTS = [{a = [1, [2]]}]",
		"VERSION = 1979-05-27T07:32:00-08:00",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 100<<10 {
			return
		}
		doc, err := Parse(b)
		if err != nil && !errors.Is(err, ErrSyntax) {
			t.Fatalf("unexpected error type: %v", err)
		}
		if err == nil && doc.NetworkPassphrase != "" && doc.NetworkPassphraseBad {
			t.Fatal("value and bad flag both set")
		}
	})
}
