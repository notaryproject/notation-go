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

package trustpolicy

import (
	"maps"
	"testing"
)

func TestTrustPolicyGettersCloneSignatureVerification(t *testing.T) {
	for _, path := range []string{"blob named", "blob global", "oci exact", "oci wildcard"} {
		t.Run(path, func(t *testing.T) {
			for _, mutation := range []string{"returned map", "source map", "empty map", "nil map"} {
				t.Run(mutation, func(t *testing.T) {
					verification := SignatureVerification{
						VerificationLevel: LevelStrict.Name,
						VerifyTimestamp:   OptionAfterCertExpiry,
						Override: map[ValidationType]ValidationAction{
							TypeExpiry:     ActionLog,
							TypeRevocation: ActionEnforce,
						},
					}
					if mutation == "empty map" {
						verification.Override = map[ValidationType]ValidationAction{}
					} else if mutation == "nil map" {
						verification.Override = nil
					}
					original := maps.Clone(verification.Override)
					source, get := newSignatureVerificationGetter(t, path, verification)
					copied := get()
					if copied.VerificationLevel != verification.VerificationLevel || copied.VerifyTimestamp != verification.VerifyTimestamp {
						t.Fatal("copy changed signature verification scalar fields")
					}
					if !maps.Equal(copied.Override, original) || (copied.Override == nil) != (original == nil) {
						t.Fatalf("copy changed overrides: got %v, want %v", copied.Override, original)
					}
					switch mutation {
					case "returned map", "empty map":
						copied.Override[TypeExpiry] = ActionEnforce
						delete(copied.Override, TypeRevocation)
						copied.Override[TypeAuthenticTimestamp] = ActionLog
						if !maps.Equal(source.Override, original) {
							t.Errorf("mutating returned overrides changed source: got %v, want %v", source.Override, original)
						}
						if next := get(); !maps.Equal(next.Override, original) {
							t.Errorf("mutating returned overrides changed later lookup: got %v, want %v", next.Override, original)
						}
					case "source map":
						source.Override[TypeExpiry] = ActionEnforce
						delete(source.Override, TypeRevocation)
						if !maps.Equal(copied.Override, original) {
							t.Errorf("mutating source overrides changed earlier copy: got %v, want %v", copied.Override, original)
						}
					}
				})
			}
		})
	}
}

func newSignatureVerificationGetter(t *testing.T, path string, verification SignatureVerification) (*SignatureVerification, func() *SignatureVerification) {
	t.Helper()
	if path == "blob named" || path == "blob global" {
		doc := BlobDocument{TrustPolicies: []BlobTrustPolicy{{
			Name:                  "test-policy",
			GlobalPolicy:          path == "blob global",
			SignatureVerification: verification,
		}}}
		return &doc.TrustPolicies[0].SignatureVerification, func() *SignatureVerification {
			t.Helper()
			var policy *BlobTrustPolicy
			var err error
			if path == "blob global" {
				policy, err = doc.GetGlobalTrustPolicy()
			} else {
				policy, err = doc.GetApplicableTrustPolicy("test-policy")
			}
			if err != nil {
				t.Fatal(err)
			}
			return &policy.SignatureVerification
		}
	}

	scope := "registry.example.test/team/image"
	if path == "oci wildcard" {
		scope = "*"
	}
	doc := OCIDocument{TrustPolicies: []OCITrustPolicy{{
		Name:                  "test-policy",
		RegistryScopes:        []string{scope},
		SignatureVerification: verification,
	}}}
	return &doc.TrustPolicies[0].SignatureVerification, func() *SignatureVerification {
		t.Helper()
		policy, err := doc.GetApplicableTrustPolicy("registry.example.test/team/image@sha256:0000000000000000000000000000000000000000000000000000000000000000")
		if err != nil {
			t.Fatal(err)
		}
		return &policy.SignatureVerification
	}
}
