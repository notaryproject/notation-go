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

package ocilayout

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
)

func TestCopy(t *testing.T) {
	t.Run("empty oci layout", func(t *testing.T) {
		err := Copy("", "", "v2")
		if err == nil {
			t.Errorf("expected error, got nil")
		}
	})

	t.Run("invalid target path permission", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("skipping test on Windows")
		}
		tempDir := t.TempDir()
		// change the permission of the tempDir to make it invalid
		if err := os.Chmod(tempDir, 0); err != nil {
			t.Fatalf("failed to change the permission of the tempDir: %v", err)
		}
		err := Copy("../../testdata/oci-layout", tempDir, "v2")
		if err == nil {
			t.Errorf("expected error, got nil")
		}

		if err := os.Chmod(tempDir, 0755); err != nil {
			t.Fatalf("failed to change the permission of the tempDir: %v", err)
		}
	})

	t.Run("copy failed", func(t *testing.T) {
		tempDir := t.TempDir()
		err := Copy("../../testdata/oci-layout", tempDir, "v3")
		if err == nil {
			t.Errorf("expected error, got nil")
		}
	})

	t.Run("copy success", func(t *testing.T) {
		tempDir := t.TempDir()
		err := Copy("../../testdata/oci-layout", tempDir, "v2")
		if err != nil {
			t.Errorf("expected nil, got %v", err)
		}
	})
}

// TestTestdataIntegrity catches OCI layout test data that line-ending
// conversion has rewritten. The -text rule in .gitattributes only applies to
// new checkouts, so a clone made earlier with core.autocrlf can still have
// converted files.
func TestTestdataIntegrity(t *testing.T) {
	const root = "../../testdata/oci-layout"
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(filepath.ToSlash(path), root+"/")
		if blob, ok := strings.CutPrefix(name, "blobs/"); ok {
			// Blobs can be binary and legitimately contain CR bytes, so
			// check them by digest instead of by line endings.
			alg, encoded, _ := strings.Cut(blob, "/")
			want := digest.NewDigestFromEncoded(digest.Algorithm(alg), encoded)
			if err := want.Validate(); err != nil {
				t.Errorf("%s: invalid blob path: %v", name, err)
			} else if got := want.Algorithm().FromBytes(content); got != want {
				t.Errorf("%s: content digest is %s", name, got)
			}
			return nil
		}
		if bytes.Contains(content, []byte("\r\n")) {
			t.Errorf("%s: has CRLF line endings", name)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if t.Failed() {
		// git restore alone skips files whose index entry still looks
		// current, so the entries are dropped first.
		t.Log("to repair, run these from the repository root " +
			"(this overwrites local changes to the test data):\n" +
			"git rm -r -q --cached internal/testdata/oci-layout\n" +
			"git restore --source=HEAD --staged --worktree -- internal/testdata/oci-layout")
	}
}
