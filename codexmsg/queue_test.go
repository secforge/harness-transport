package codexmsg

import (
	"os"
	"path/filepath"
	"testing"
)

func TestThreadOfReadsTheOpenTranscript(t *testing.T) {
	const a, b = "01a2c277-c275-7370-ab62-a27eba00d51f", "01a2c27f-2303-79f0-bb47-5856a7d27719"
	const alone = "codex\x00resume\x00--no-daemon\x00" + a + "\x00"
	file := func(id string) string { return "/x/rollout-2026-12-29T16-42-38-" + id + ".jsonl" }
	for name, tc := range map[string]struct {
		args string
		open []string
		want string
	}{
		"none":       {alone, []string{"/dev/null", "/x/history.jsonl"}, ""},
		"one":        {alone, []string{"/dev/null", file(a)}, a},
		"one, twice": {alone, []string{file(a), file(a)}, a},
		"two":        {alone, []string{file(a), file(b)}, ""},
		"compressed": {alone, []string{file(a) + ".zst"}, ""},
		// These serve several sessions, whichever is open now.
		"app server": {"codex\x00app-server\x00--listen\x00stdio://\x00", []string{file(a)}, ""},
		"no option":  {"codex\x00resume\x00" + a + "\x00", []string{file(a)}, ""},
	} {
		process := t.TempDir()
		dir := filepath.Join(process, "fd")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(process, "cmdline"), []byte(tc.args), 0o600); err != nil {
			t.Fatal(err)
		}
		for i, target := range tc.open {
			if err := os.Symlink(target, filepath.Join(dir, string(rune('0'+i)))); err != nil {
				t.Skipf("cannot make a link here: %v", err)
			}
		}
		if got, err := threadOf(process); got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%s: %q, %v, want %q", name, got, err, tc.want)
		}
	}
}
