package codexmsg

import (
	"os"
	"path/filepath"
	"testing"
)

func TestThreadOfReadsTheOpenTranscript(t *testing.T) {
	const a, b = "01a2c277-c275-7370-ab62-a27eba00d51f", "01a2c27f-2303-79f0-bb47-5856a7d27719"
	file := func(id string) string { return "/x/rollout-2026-12-29T16-42-38-" + id + ".jsonl" }
	for name, tc := range map[string]struct {
		open []string
		want string
	}{
		"none":       {[]string{"/dev/null", "/x/history.jsonl"}, ""},
		"one":        {[]string{"/dev/null", file(a)}, a},
		"one, twice": {[]string{file(a), file(a)}, a},
		"two":        {[]string{file(a), file(b)}, ""},
		"compressed": {[]string{file(a) + ".zst"}, ""},
	} {
		dir := t.TempDir()
		for i, target := range tc.open {
			if err := os.Symlink(target, filepath.Join(dir, string(rune('0'+i)))); err != nil {
				t.Skipf("cannot make a link here: %v", err)
			}
		}
		if got, err := threadOf(dir); got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%s: %q, %v, want %q", name, got, err, tc.want)
		}
	}
}
