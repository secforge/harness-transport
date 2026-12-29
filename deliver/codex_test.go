package deliver

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/secforge/harness-transport/codexmsg"
)

// fakeDaemon is a stand-in Codex app server: the WebSocket upgrade plus a
// JSON-RPC responder. It exists so the Codex path can be exercised without a
// live daemon and, more importantly, so the echo-verification path can be
// tested with a deliberately WRONG echo, which a real daemon will not produce.
type fakeDaemon struct {
	path string
	// mangleEcho rewrites the echoed text, to simulate a receipt that does
	// not match what was sent.
	mangleEcho func(string) string
	lastText   chan string
}

func startFakeDaemon(t *testing.T) *fakeDaemon {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "app-server-control.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("cannot bind a unix socket here: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	d := &fakeDaemon{path: path, lastText: make(chan string, 4)}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go d.handle(conn)
		}
	}()
	return d
}

func (d *fakeDaemon) handle(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	h := sha1.New()
	io.WriteString(h, req.Header.Get("Sec-WebSocket-Key")+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
	fmt.Fprintf(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(h.Sum(nil)))

	for {
		msg, err := readFrame(br)
		if err != nil {
			return
		}
		var r struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if json.Unmarshal(msg, &r) != nil {
			return
		}
		var result any = map[string]any{}
		if r.Method == codexmsg.MethodThreadQueueAdd {
			var p codexmsg.ThreadQueueAddParams
			json.Unmarshal(r.Params, &p)
			text := ""
			if len(p.Input) > 0 {
				text = p.Input[0].Text
			}
			select {
			case d.lastText <- text:
			default:
			}
			echo := text
			if d.mangleEcho != nil {
				echo = d.mangleEcho(text)
			}
			result = map[string]any{"queuedSubmission": map[string]any{
				"id":    "sub-1",
				"input": []map[string]any{{"type": "text", "text": echo, "text_elements": []any{}}},
			}}
		}
		resp, _ := json.Marshal(map[string]any{"id": json.RawMessage(r.ID), "result": result})
		if writeFrame(conn, resp) != nil {
			return
		}
	}
}

// Minimal server-side framing: read a masked client frame, write an unmasked
// one. Only what the test needs.
func readFrame(br *bufio.Reader) ([]byte, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(br, head); err != nil {
		return nil, err
	}
	n := uint64(head[1] & 0x7f)
	switch n {
	case 126:
		ext := make([]byte, 2)
		io.ReadFull(br, ext)
		n = uint64(ext[0])<<8 | uint64(ext[1])
	case 127:
		ext := make([]byte, 8)
		io.ReadFull(br, ext)
		n = 0
		for _, b := range ext {
			n = n<<8 | uint64(b)
		}
	}
	var mask [4]byte
	if head[1]&0x80 != 0 {
		if _, err := io.ReadFull(br, mask[:]); err != nil {
			return nil, err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(br, payload); err != nil {
		return nil, err
	}
	if head[1]&0x80 != 0 {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return payload, nil
}

func writeFrame(w io.Writer, payload []byte) error {
	var head []byte
	switch {
	case len(payload) < 126:
		head = []byte{0x81, byte(len(payload))}
	case len(payload) <= 0xFFFF:
		head = []byte{0x81, 126, byte(len(payload) >> 8), byte(len(payload))}
	default:
		head = []byte{0x81, 127, 0, 0, 0, 0, byte(len(payload) >> 24), byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}
	}
	if _, err := w.Write(head); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// codexUnder points a Codex backend at a fake daemon by setting CODEX_HOME to
// the directory holding the socket's parent.
func codexUnder(t *testing.T, d *fakeDaemon) *codexBackend {
	t.Helper()
	// The backend resolves $CODEX_HOME/app-server-control/app-server-control.sock,
	// so stage the socket at that path.
	home := t.TempDir()
	dir := filepath.Join(home, "app-server-control")
	if err := mkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := symlink(d.path, filepath.Join(dir, "app-server-control.sock")); err != nil {
		t.Skipf("cannot stage the control socket: %v", err)
	}
	t.Setenv("CODEX_HOME", home)
	return &codexBackend{}
}

func TestCodexDeliverVerifiesTheEcho(t *testing.T) {
	d := startFakeDaemon(t)
	c := codexUnder(t, d)
	if err := c.Adopt(map[string]any{"threadId": "thread-a"}); err != nil {
		t.Fatalf("adopt: %v", err)
	}
	defer c.Close()

	r, err := c.Deliver(context.Background(), Delivery{Cursor: "c-1", Body: "relayed content"})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if r.Observation != ObservedStored {
		t.Errorf("Observation = %v, want stored when the echo matches", r.Observation)
	}
	select {
	case got := <-d.lastText:
		if !strings.Contains(got, "relayed content") || !strings.Contains(got, "c-1") {
			t.Errorf("the daemon received %q, want body and cursor", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the daemon received nothing")
	}
}

// A receipt that does not echo what was sent must not be reported as stored:
// acknowledgement and integrity fail independently, which is the whole reason
// the observation distinguishes the two.
func TestCodexReportsAMismatchedEchoHonestly(t *testing.T) {
	d := startFakeDaemon(t)
	d.mangleEcho = func(s string) string { return s[:len(s)/2] }
	c := codexUnder(t, d)
	c.Adopt(map[string]any{"threadId": "thread-a"})
	defer c.Close()

	r, err := c.Deliver(context.Background(), Delivery{Cursor: "c-1", Body: "relayed content"})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if r.Observation != ObservedAccepted {
		t.Errorf("Observation = %v, want accepted — acknowledged but not verified", r.Observation)
	}
	if !strings.Contains(r.Detail, "re-read from the cursor") {
		t.Errorf("Detail should point at the cursor fallback: %q", r.Detail)
	}
}

func TestCodexRefusesOversize(t *testing.T) {
	d := startFakeDaemon(t)
	c := codexUnder(t, d)
	c.Adopt(map[string]any{"threadId": "thread-a"})
	defer c.Close()

	max, err := c.MaxIntactBytes()
	if err != nil {
		t.Fatal(err)
	}
	// The floor is bytes against a character limit, which needs no
	// conversion: characters <= bytes, so a byte budget at the limit is
	// already safe. Only the trailer overhead comes off.
	if max <= 0 || max >= codexMaxChars {
		t.Fatalf("MaxIntactBytes = %d, want a margin under the daemon's %d", max, codexMaxChars)
	}

	// Refusal is decided on what the daemon counts, not on the floor.
	_, err = c.Deliver(context.Background(), Delivery{Cursor: "c", Body: strings.Repeat("x", codexMaxChars+1)})
	if err == nil {
		t.Fatal("a message over the daemon's character limit must be refused before it is sent")
	}
	if !strings.Contains(err.Error(), "characters") {
		t.Errorf("the error should be stated in the units the daemon enforces: %v", err)
	}

	// A body of four-byte characters filling the whole byte floor is the
	// case the discarded division was meant to protect against. It fits,
	// because those bytes buy only a quarter as many characters — which is
	// the inequality running in this method's favour rather than against it.
	if ok, _, _ := c.Fits(Delivery{Body: strings.Repeat("\U0001F600", max/4)}); !ok {
		t.Error("four-byte characters filling the byte floor should fit: characters <= bytes")
	}
}

// Small filesystem helpers, kept here so the test file is self-contained.
func mkdirAll(p string) error       { return os.MkdirAll(p, 0o700) }
func symlink(from, to string) error { return os.Symlink(from, to) }

// Adopt is documented as safe on every request, so a request carrying no
// thread id must adopt nothing and report no error. A caller treating any
// error as a refusal would otherwise tell its user delivery was refused
// every time an ordinary request arrived.
func TestAdoptIgnoresARequestWithNoThreadID(t *testing.T) {
	c := newCodex("test")
	for _, meta := range []map[string]any{nil, {}, {"itemId": "x"}} {
		if err := c.Adopt(meta); err != nil {
			t.Errorf("Adopt(%v) = %v, want nothing adopted and no error", meta, err)
		}
	}
	if c.thread != "" {
		t.Errorf("thread = %q; nothing should have been adopted", c.thread)
	}
	if err := c.Adopt(map[string]any{"threadId": 42}); err == nil {
		t.Error("a malformed thread id is still an error")
	}
}

// TestMain lets this test binary stand in for the codex program: called as
// `codex queue` it records its arguments instead of running tests.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "queue" {
		if os.Getenv("FAKE_CODEX_FAILS") != "" {
			fmt.Fprintln(os.Stderr, "starting\nno such thread")
			os.Exit(1)
		}
		raw, _ := json.Marshal(os.Args)
		if err := os.WriteFile(os.Getenv("FAKE_CODEX_LOG"), raw, 0o600); err != nil {
			os.Exit(2)
		}
		return
	}
	os.Exit(m.Run())
}

// codexAlone is a backend of a session started without the shared daemon.
func codexAlone(t *testing.T) (c *codexBackend, args func() []string, cache string) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("FAKE_CODEX_LOG", log)
	t.Setenv("CODEX_HOME", t.TempDir())
	// Where os.UserCacheDir looks, on each platform.
	home := t.TempDir()
	for _, name := range []string{"XDG_CACHE_HOME", "HOME", "LocalAppData"} {
		t.Setenv(name, home)
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	c = &codexBackend{name: "mcp:room", executable: os.Executable}
	if err := c.Adopt(map[string]any{"threadId": "thread-a"}); err != nil {
		t.Fatal(err)
	}
	return c, func() (args []string) {
		raw, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &args); err != nil {
			t.Fatal(err)
		}
		return args
	}, filepath.Join(cache, "harness-transport", "codex")
}

func TestCodexDeliversWithoutADaemon(t *testing.T) {
	c, args, dir := codexAlone(t)
	if ok, why := c.Available(); !ok {
		t.Fatalf("not available: %s", why)
	}
	if err := mkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "message-old.md")
	if err := os.WriteFile(old, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-31 * 24 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}

	r, err := c.Deliver(context.Background(), Delivery{Cursor: "c-1", Body: "a secret"})
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if r.Observation != ObservedAccepted {
		t.Errorf("Observation = %v, want accepted", r.Observation)
	}
	got := args()
	if len(got) != 4 || got[0] != "codex" || got[1] != "queue" || got[2] != "--thread=thread-a" {
		t.Fatalf("called %q", got)
	}
	if strings.Contains(got[3], "a secret") {
		t.Errorf("the message is readable in the list of processes: %q", got[3])
	}
	intro, path, _ := strings.Cut(got[3], " @")
	if !strings.HasPrefix(intro, "--message=Message from mcp:room, ") {
		t.Errorf("queued %q, want it to name the sender", intro)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(text) != "a secret\n\n[cursor: c-1]" {
		t.Errorf("the file holds %q", text)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("others can read the file: %v", info.Mode())
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Error("a message file past its time was kept")
	}
}

func TestCodexSaysWhyQueueingFailed(t *testing.T) {
	c, _, dir := codexAlone(t)
	t.Setenv("FAKE_CODEX_FAILS", "1")
	_, err := c.Deliver(context.Background(), Delivery{Body: "x"})
	if err == nil || !strings.Contains(err.Error(), "no such thread") {
		t.Errorf("Deliver = %v, want what codex said", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("%d message file(s) left of a message that was not queued", len(left))
	}
}

// A daemon that died leaves its socket file behind.
func TestCodexDeliversPastADeadDaemon(t *testing.T) {
	c, args, _ := codexAlone(t)
	dir := filepath.Join(os.Getenv("CODEX_HOME"), "app-server-control")
	if err := mkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "app-server-control.sock"), Net: "unix"})
	if err != nil {
		t.Skipf("cannot bind a unix socket here: %v", err)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()
	if _, err := c.Deliver(context.Background(), Delivery{Body: "x"}); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	args()
}

func TestCodexUnreachableSaysBothReasons(t *testing.T) {
	c, _, _ := codexAlone(t)
	c.executable = func() (string, error) { return "", fmt.Errorf("launched by something else") }
	ok, why := c.Available()
	if ok || !strings.Contains(why, "no app-server daemon socket") || !strings.Contains(why, "launched by something else") {
		t.Errorf("Available = %v, %q", ok, why)
	}
}

// After a restart the harness names its thread only with the next tool call,
// which may never come. Its process tells before that.
func TestCodexFindsItsThreadBeforeAnyCall(t *testing.T) {
	c, args, _ := codexAlone(t)
	c.thread = ""
	c.parentThread = func() (string, error) { return "thread-open", nil }
	if _, err := c.Deliver(context.Background(), Delivery{Body: "x"}); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if got := args()[2]; got != "--thread=thread-open" {
		t.Errorf("queued for %q", got)
	}
	// The harness's own word wins, and is no second session.
	if err := c.Adopt(map[string]any{"threadId": "thread-named"}); err != nil {
		t.Fatalf("Adopt: %v", err)
	}
	if got := c.target(); got != "thread-named" {
		t.Errorf("target = %q, want what the harness named", got)
	}
	c.Adopt(map[string]any{"threadId": "thread-other"})
	if ok, _ := c.Available(); ok || c.target() != "" {
		t.Error("two sessions reached this process and it still delivers")
	}
}

// A shared daemon serves every session, so its process does not say which.
func TestCodexDoesNotGuessAThreadBehindADaemon(t *testing.T) {
	c := codexUnder(t, startFakeDaemon(t))
	c.executable = os.Executable
	c.parentThread = func() (string, error) { return "thread-open", nil }
	if ok, _ := c.Available(); ok {
		t.Error("a thread was guessed")
	}
}

// Seen with 0.180.0: a starting session closes its transcript and opens it
// again, between the question whether it can be reached and the delivery.
func TestCodexWaitsForATranscriptBeingReopened(t *testing.T) {
	c, args, _ := codexAlone(t)
	c.thread = ""
	asked := 0
	c.parentThread = func() (string, error) {
		if asked++; asked == 2 || asked == 3 {
			return "", fmt.Errorf("no thread open")
		}
		return "thread-open", nil
	}
	if _, err := c.Deliver(context.Background(), Delivery{Body: "x"}); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if got := args()[2]; got != "--thread=thread-open" {
		t.Errorf("queued for %q", got)
	}
}
