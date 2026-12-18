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
	"testing"
	"unicode/utf8"
)

func FuzzParseDistinguishedName(f *testing.F) {
	f.Fuzz(func(t *testing.T, name string) {
		_, _ = ParseDistinguishedName(name)
	})
}

func FuzzGoSubjectRFC4514(f *testing.F) {
	for _, value := range []string{"ordinary", "A\x00B", `A\00B`, "\\\x00", " #,+;<>\"\\ ", "\u6f22\u2766"} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if value == "" || len(value) > 64 || !utf8.ValidString(value) {
			t.Skip()
		}
		assertGoSubjectRFC4514(t, value, nil)
	})
}
