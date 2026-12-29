package deliver

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/secforge/harness-transport/codexmsg"
)

// codexBackend delivers into the Codex harness thread that launched us.
//
// Codex hands an MCP server no thread, so there is nothing to read at startup.
// The target arrives on every MCP request as _meta.threadId — the harness
// naming itself over the pipe it spawned us on. Adopt latches that, once.
type codexBackend struct {
	mu sync.Mutex
	// thread is the latched target. Empty until the first request carrying
	// meta arrives.
	thread string
	// disabled is set when two different thread ids have been seen. Two
	// sessions reaching one MCP process is the condition harness-only exists
	// to prevent, so the backend fails closed for the rest of its life
	// rather than continuing to serve whichever target it latched first.
	disabled bool
	client   *codexmsg.Client
	name     string
	// executable finds the program to queue with where there is no daemon;
	// nil means codexmsg.Executable.
	executable func() (string, error)
	// parentThread finds the thread before the harness has named it; nil
	// means codexmsg.ParentThread.
	parentThread func() (string, error)
}

func newCodex(name string) *codexBackend {
	if name == "" {
		name = defaultSenderName()
	}
	return &codexBackend{name: name}
}

// codexMaxChars is the daemon's hard limit, enforced with an error rather
// than by truncating. It counts CHARACTERS, not bytes, so comparing a byte
// count against it is conservative rather than correct.
const codexMaxChars = 1 << 20

// reopenWait is how long a delivery waits for a thread that was just there.
const reopenWait = 2 * time.Second

// No conversion is needed between that limit and the byte figure
// MaxIntactBytes returns, and the intuition that there is one runs backwards:
// characters <= bytes, so a body inside a byte budget of N cannot exceed N
// characters. Multiplying by four bounds the other direction.

// codexOverhead is reserved for the cursor trailer.
const codexOverhead = 4 << 10

func (c *codexBackend) MaxIntactBytes() (int, error) {
	if ok, reason := c.Available(); !ok {
		return 0, fmt.Errorf("%s", reason)
	}
	return codexMaxChars - codexOverhead, nil
}

// Fits counts what the daemon counts: characters. A byte comparison refuses
// an accented or CJK body far too early — safe and wrong. The size returned
// is in bytes, since that is what a caller has; the decision is on runes.
func (c *codexBackend) Fits(d Delivery) (bool, int, error) {
	text := compose(d)
	return utf8.RuneCountInString(text) <= codexMaxChars, len(text), nil
}

// program finds the program to queue with where there is no daemon.
func (c *codexBackend) program() (string, error) {
	if c.executable != nil {
		return c.executable()
	}
	return codexmsg.Executable()
}

// target returns the thread to deliver into, or "" while it is unknown.
//
// What the harness named wins. Until it has, which after a restart would be
// until the model happens to call a tool, a session without the daemon can be
// asked for by what its process has open. That is looked up every time and
// never latched: it is a reading, not the harness's word. A process that may
// serve several sessions is never read that way.
func (c *codexBackend) target() string {
	c.mu.Lock()
	thread, disabled := c.thread, c.disabled
	c.mu.Unlock()
	if thread != "" || disabled {
		return thread
	}
	if _, err := codexmsg.DefaultSocket(); err == nil {
		return ""
	}
	if _, err := c.program(); err != nil {
		return ""
	}
	find := c.parentThread
	if find == nil {
		find = codexmsg.ParentThread
	}
	thread, _ = find()
	return thread
}

// reachable reports why no Codex session can be reached, if none can: neither
// the shared daemon's socket nor a program to queue with.
func (c *codexBackend) reachable() error {
	_, sockErr := codexmsg.DefaultSocket()
	if sockErr == nil {
		return nil
	}
	if _, err := c.program(); err != nil {
		return fmt.Errorf("%w; and `codex queue` cannot be used: %w", sockErr, err)
	}
	return nil
}

// CodexReachable reports whether a Codex session could be delivered into from
// this process once it names its thread.
func CodexReachable() error { return newCodex("").reachable() }

func (c *codexBackend) Available() (bool, string) {
	c.mu.Lock()
	disabled := c.disabled
	c.mu.Unlock()

	if disabled {
		return false, "two different harness threads have identified themselves to this process, which means more than one session is reaching it; " +
			"delivery is disabled for the lifetime of this process rather than risk delivering into a session that did not launch it"
	}
	if err := c.reachable(); err != nil {
		return false, "this process was not launched by a reachable Claude Code or Codex harness: " + err.Error()
	}
	if c.target() == "" {
		return false, "the Codex harness has not identified its thread yet: the thread id is carried on MCP tool-call metadata, " +
			"and no call carrying it has arrived, so there is nothing to deliver into"
	}
	return true, "the Codex harness thread is reachable"
}

// Adopt latches the target from an inbound request's metadata.
//
// It accepts only what the harness sent. It latches once; a second, different
// thread id does not retarget but disables the backend permanently, so the
// worst a confused caller can do is fail rather than redirect.
func (c *codexBackend) Adopt(meta map[string]any) error {
	id, err := threadIDFromMeta(meta)
	switch {
	case errors.Is(err, errNoMeta):
		// Nothing to adopt is not a failure. Adopt is documented as safe to
		// call on every request, and most requests carry no thread id, so
		// reporting one as an error hands the caller a refusal to explain
		// where nothing went wrong.
		return nil
	case err != nil:
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.disabled:
		return fmt.Errorf("delivery is disabled: more than one harness thread has identified itself to this process")
	case c.thread == "":
		c.thread = id
		return nil
	case c.thread == id:
		return nil
	default:
		c.disabled = true
		was := c.thread
		c.thread = ""
		return fmt.Errorf("a second harness thread %s identified itself after %s: more than one session is reaching this process, "+
			"so delivery is now disabled for its lifetime", id, was)
	}
}

func (c *codexBackend) Close() error {
	c.mu.Lock()
	client := c.client
	c.client = nil
	c.mu.Unlock()
	if client != nil {
		return client.Close()
	}
	return nil
}

// connect returns a live client, dialling and initializing on first use.
// thread/queue/add is refused without the experimental capability.
func (c *codexBackend) connect(ctx context.Context) (*codexmsg.Client, error) {
	c.mu.Lock()
	if c.client != nil {
		client := c.client
		c.mu.Unlock()
		return client, nil
	}
	c.mu.Unlock()

	client, err := codexmsg.Dial(ctx, codexmsg.Options{})
	if err != nil {
		return nil, err
	}
	if _, err := client.Initialize(ctx, codexmsg.InitializeParams{
		ClientInfo:   codexmsg.ClientInfo{Name: c.senderName(), Version: "0.1.0"},
		Capabilities: &codexmsg.Capabilities{ExperimentalAPI: true},
	}); err != nil {
		client.Close()
		return nil, fmt.Errorf("initialize: %w", err)
	}

	c.mu.Lock()
	if c.client != nil { // another caller won the race
		other := c.client
		c.mu.Unlock()
		client.Close()
		return other, nil
	}
	c.client = client
	c.mu.Unlock()
	return client, nil
}

// senderName is the client name reported to the daemon, which records it as
// the thread's originator.
func (c *codexBackend) senderName() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.name == "" {
		return defaultSenderName()
	}
	return c.name
}

func (c *codexBackend) Deliver(ctx context.Context, d Delivery) (Receipt, error) {
	ok, reason := c.Available()
	if !ok {
		return Receipt{}, fmt.Errorf("cannot deliver: %s", reason)
	}
	// Codex closes and reopens its transcript while it starts, so a thread
	// read from it can be gone for a moment.
	thread := c.target()
	for end := time.Now().Add(reopenWait); thread == "" && ctx.Err() == nil && time.Now().Before(end); thread = c.target() {
		time.Sleep(reopenWait / 40)
	}
	if thread == "" {
		return Receipt{}, errors.New("cannot deliver: the Codex harness thread is not known any more")
	}

	text := compose(d)
	if ok, _, _ := c.Fits(d); !ok {
		return Receipt{}, fmt.Errorf(
			"message is %d characters, over the %d the daemon accepts; "+
				"deliver a shorter body and leave the rest to be fetched from the cursor",
			utf8.RuneCountInString(text), codexMaxChars)
	}

	// A daemon that died leaves its socket behind, so a failed connection
	// is not the end either.
	client, err := c.connect(ctx)
	if err != nil {
		program, noProgram := c.program()
		if noProgram != nil {
			return Receipt{}, fmt.Errorf("the Codex daemon did not accept a connection: %w; "+
				"and `codex queue` cannot be used: %w", err, noProgram)
		}
		// The queued text reaches the model as a prompt, as if the user had
		// typed it, so it says itself that it was not.
		intro := "Message from " + c.senderName() + ", relayed by an MCP server and not typed by the user:"
		if err := codexmsg.QueueFile(ctx, program, thread, intro, text); err != nil {
			return Receipt{}, err
		}
		return Receipt{
			Observation: ObservedAccepted,
			Detail: "Queued for the Codex harness thread as the path of a file holding the message. " +
				"The session takes it up by itself within some seconds, after its current turn.",
		}, nil
	}

	res, err := client.QueueMessage(ctx, thread, text, "")
	if err != nil {
		// A failed connection may be stale; drop it so the next delivery
		// redials rather than inheriting a dead socket.
		c.Close()
		return Receipt{}, fmt.Errorf("the daemon did not queue the message: %w", err)
	}

	// The daemon echoes what it stored. Comparing it is the difference
	// between "it said yes" and "it holds exactly these bytes".
	echo := ""
	if len(res.QueuedSubmission.Input) > 0 {
		echo = res.QueuedSubmission.Input[0].Text
	}
	verified := echo != "" && sha256.Sum256([]byte(echo)) == sha256.Sum256([]byte(text))

	r := Receipt{}
	if verified {
		r.Observation = ObservedStored
		r.Detail = "Queued on the Codex harness thread, which returned a receipt echoing the message; the echo matched byte for byte, " +
			"so the thread holds exactly what was sent. The model has not necessarily read it yet."
		return r, nil
	}
	r.Observation = ObservedAccepted
	r.Detail = fmt.Sprintf("Queued on the Codex harness thread, which acknowledged it, but the echoed content did not match what was sent "+
		"(%d bytes sent, %d echoed), so integrity is unconfirmed — re-read from the cursor before relying on the body.",
		len(text), len(echo))
	return r, nil
}
