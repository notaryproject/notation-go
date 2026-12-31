// Copyright The Notary Project Authors.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pkix

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"regexp"
	"testing"
)

func rfc4514Pattern() *regexp.Regexp {
	pair := `\\(?:[ "#+,;<=>\\]|[0-9A-Fa-f]{2})`
	lead := `[\x01-\x1f\x21\x24-\x2a\x2d-\x3a\x3d\x3f-\x5b\x5d-\x{10ffff}]`
	inner := `[\x01-\x21\x23-\x2a\x2d-\x3a\x3d\x3f-\x5b\x5d-\x{10ffff}]`
	trail := `[\x01-\x1f\x21\x23-\x2a\x2d-\x3a\x3d\x3f-\x5b\x5d-\x{10ffff}]`
	value := `(?:(?:` + lead + `|` + pair + `)(?:(?:` + inner + `|` + pair + `)*(?:` + trail + `|` + pair + `))?)?`
	number := `(?:0|[1-9][0-9]*)`
	attributeType := `(?:[A-Za-z][A-Za-z0-9-]*|` + number + `(?:\.` + number + `)+)`
	attribute := attributeType + `=(?:` + value + `|#(?:[0-9A-Fa-f]{2})+)`
	rdn := attribute + `(?:\+` + attribute + `)*`
	return regexp.MustCompile(`^(?:` + rdn + `(?:,` + rdn + `)*)?$`)
}

var validRFC4514DN = rfc4514Pattern()

func assertGoSubjectRFC4514(t *testing.T, value string, extra []pkix.AttributeTypeAndValue) {
	t.Helper()
	subject := pkix.Name{
		Country:      []string{"US"},
		Province:     []string{"WA"},
		Organization: []string{value},
		ExtraNames:   extra,
	}
	formatted := EscapeRawNUL(subject.String())
	if !validRFC4514DN.MatchString(formatted) {
		t.Fatalf("subject %q produced non-RFC 4514 DN %q", value, formatted)
	}
	parsed, err := ParseDistinguishedName(formatted)
	if err != nil {
		t.Fatalf("parse subject %q, DN %q: %v", value, formatted, err)
	}
	if got := parsed["O"]; got != value {
		t.Fatalf("subject %q round-tripped as %q, DN %q", value, got, formatted)
	}
	for _, attribute := range extra {
		if got := parsed[attribute.Type.String()]; got != attribute.Value {
			t.Fatalf("attribute %s round-tripped as %q, want %q", attribute.Type, got, attribute.Value)
		}
	}
}

func TestEscapeRawNUL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"raw NUL", "O=A\x00B", `O=A\00B`},
		{"already escaped NUL", `O=A\00B`, `O=A\00B`},
		{"literal backslash and zeroes", `O=A\\00B`, `O=A\\00B`},
		{"backslash before raw NUL", "O=A\\\\\x00B", `O=A\\\00B`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EscapeRawNUL(tt.in); got != tt.want {
				t.Errorf("EscapeRawNUL(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestGoSubjectRFC4514(t *testing.T) {
	for r := rune(0); r < 128; r++ {
		for _, value := range []string{string(r) + "x", "x" + string(r) + "y", "x" + string(r)} {
			assertGoSubjectRFC4514(t, value, nil)
		}
	}
	for _, value := range []string{
		"\x00",
		"\\\x00",
		"\x00\\",
		"\"\\\x00 ,+;<>=#\t",
		"# leading",
		"  ",
		`literal\00`,
		"\u00e9\u6f22\u2766",
		"\U0010ffff",
	} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) { assertGoSubjectRFC4514(t, value, nil) })
	}
	assertGoSubjectRFC4514(t, "example", []pkix.AttributeTypeAndValue{{
		Type:  asn1.ObjectIdentifier{1, 2, 3, 4},
		Value: "custom\x00value",
	}})
}

func TestRFC4514Pattern(t *testing.T) {
	pattern := rfc4514Pattern()
	for _, tt := range []struct {
		dn    string
		valid bool
	}{
		{`O=A\00B,ST=WA,C=US`, true},
		{`O=A\"B\\C,ST=WA,C=US`, true},
		{`1.2.3.4=#0c03410042,O=example`, true},
		{"O=A\x00B,ST=WA,C=US", false},
		{`O=A"B,ST=WA,C=US`, false},
		{`O= A,ST=WA,C=US`, false},
		{`O=A ,ST=WA,C=US`, false},
	} {
		if got := pattern.MatchString(tt.dn); got != tt.valid {
			t.Errorf("RFC 4514 pattern for %q = %v, want %v", tt.dn, got, tt.valid)
		}
	}
}

func TestParseDistinguishedName(t *testing.T) {
	// Test cases
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{
			name:    "valid DN",
			input:   "C=US,ST=California,O=Notary Project",
			wantErr: false,
		},
		{
			name:    "valid DN with State alias",
			input:   "C=US,S=California,O=Notary Project",
			wantErr: false,
		},
		{
			name:    "invalid DN",
			input:   "C=US,ST=California",
			wantErr: true,
		},
		{
			name:    "invalid DN without State",
			input:   "C=US,O=Notary Project",
			wantErr: true,
		},
		{
			name:    "invalid DN without State",
			input:   "invalid",
			wantErr: true,
		},
		{
			name:    "duplicate RDN attribute",
			input:   "C=US,ST=California,O=Notary Project,S=California",
			wantErr: true,
		},
		{
			name:    "duplicate RDN attribute with empty first value",
			input:   "C=US,ST=California,O=Notary Project,CN=,CN=Notary",
			wantErr: true,
		},
		{
			name:    "duplicate S and ST with empty S value",
			input:   "C=US,S=,ST=California,O=Notary Project",
			wantErr: true,
		},
		{
			name:    "literal =# in attribute value",
			input:   "C=US,ST=California,O=Notary Project=#",
			wantErr: false,
		},
		{
			name:    "invalid ASN1 hexadecimal encoding",
			input:   "C=US,ST=California,O=Notary Project,2.5.4.15=#zz",
			wantErr: true,
		},
		{
			name:    "truncated ASN1 value",
			input:   "C=US,ST=California,O=Notary Project,2.5.4.15=#13034f",
			wantErr: true,
		},
		{
			name:    "multi-valued RDN attributes",
			input:   "OU=Sales+CN=J.  Smith,DC=example,DC=net",
			wantErr: true,
		},
	}

	// Run tests
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseDistinguishedName(tt.input)
			if tt.wantErr != (err != nil) {
				t.Errorf("ParseDistinguishedName() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestIsSubsetDN(t *testing.T) {
	// Test cases
	tests := []struct {
		name string
		dn1  map[string]string
		dn2  map[string]string
		want bool
	}{
		{
			name: "subset DN",
			dn1: map[string]string{
				"C":  "US",
				"ST": "California",
				"O":  "Notary Project",
			},
			dn2: map[string]string{
				"C":  "US",
				"ST": "California",
				"O":  "Notary Project",
				"L":  "Los Angeles",
			},
			want: true,
		},
		{
			name: "not subset DN",
			dn1: map[string]string{
				"C":  "US",
				"ST": "California",
				"O":  "Notary Project",
			},
			dn2: map[string]string{
				"C":  "US",
				"ST": "California",
				"O":  "Notary Project 2",
				"L":  "Los Angeles",
				"CN": "Notary",
			},
			want: false,
		},
		{
			name: "not subset DN 2",
			dn1: map[string]string{
				"C":  "US",
				"ST": "California",
				"O":  "Notary Project",
				"CN": "Notary",
			},
			dn2: map[string]string{
				"C":  "US",
				"ST": "California",
				"O":  "Notary Project",
				"L":  "Los Angeles",
			},
			want: false,
		},
	}

	// Run tests
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsSubsetDN(tt.dn1, tt.dn2); got != tt.want {
				t.Errorf("IsSubsetDN() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseDistinguishedNameASN1(t *testing.T) {
	dn, err := ParseDistinguishedName("C=NL,ST=Zuid-Holland,O=Technolution B.V.,1.3.6.1.4.1.311.60.2.1.3=#13024e4c,2.5.4.15=#131450726976617465204f7267616e697a6174696f6e")
	if err != nil {
		t.Fatal(err)
	}
	if dn["1.3.6.1.4.1.311.60.2.1.3"] != "NL" || dn["2.5.4.15"] != "Private Organization" {
		t.Fatalf("unexpected decoded ASN1 attributes: %v", dn)
	}
}
