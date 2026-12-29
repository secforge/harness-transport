package codexmsg

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

// A session started without the shared daemon has an app server of its own
// inside the CLI, which nothing outside can connect to. It still takes queued
// messages: the queue is a database under the Codex home, and such a session
// reads it on its own every few seconds. `codex queue` writes there.

// messageLife is how long a message file is kept. A message waits in the
// queue for as long as its session is busy or closed, so this is generous.
const messageLife = 30 * 24 * time.Hour

// Executable returns the Codex program to queue a message with.
//
// On Linux it is the program that launched this process, and nothing else:
// that is by construction the version whose queue is to be written, also
// after an update replaced the file, and a process Codex did not launch gets
// an error instead of whatever codex is installed. Elsewhere the parent's
// program cannot be read without a dependency, so it is codex on PATH.
func Executable() (string, error) {
	if runtime.GOOS == "linux" {
		link := fmt.Sprintf("/proc/%d/exe", os.Getppid())
		target, err := os.Readlink(link)
		if err != nil {
			return "", fmt.Errorf("cannot tell which program launched this process: %w", err)
		}
		if !isCodex(target) {
			return "", fmt.Errorf("this process was launched by %s, not by Codex",
				filepath.Base(strings.TrimSuffix(target, " (deleted)")))
		}
		return link, nil
	}
	path, err := exec.LookPath("codex")
	if err != nil {
		return "", fmt.Errorf("no codex program on PATH: %w", err)
	}
	return path, nil
}

func isCodex(path string) bool {
	name := filepath.Base(strings.TrimSuffix(path, " (deleted)"))
	return name == "codex" || strings.HasPrefix(name, "codex-")
}

// rollout is the name of a session's transcript, which ends in its thread id.
var rollout = regexp.MustCompile(`^rollout-.+-([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.jsonl$`)

// ParentThread returns the thread of the session that launched this process,
// for a session started with --no-daemon: it runs in the process that launched
// us and holds its transcript open.
//
// Everything else is an error. An app server, the shared daemon or one an
// editor started, launches the MCP servers of all its sessions, so the one
// transcript it has open may be another session's; only the option says that
// there is no such server. More than one open transcript, as with subagents,
// does not say which is meant. And only Linux lets us look.
func ParentThread() (string, error) {
	return threadOf(fmt.Sprintf("/proc/%d", os.Getppid()))
}

func threadOf(process string) (string, error) {
	args, err := os.ReadFile(filepath.Join(process, "cmdline"))
	if err != nil {
		return "", err
	}
	if !slices.Contains(strings.Split(string(args), "\x00"), "--no-daemon") {
		return "", errors.New("the process that launched this one may serve several sessions")
	}
	fds := filepath.Join(process, "fd")
	entries, err := os.ReadDir(fds)
	if err != nil {
		return "", err
	}
	thread := ""
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join(fds, e.Name()))
		if err != nil {
			continue // closed since
		}
		m := rollout.FindStringSubmatch(filepath.Base(target))
		if m == nil || m[1] == thread {
			continue
		}
		if thread != "" {
			return "", errors.New("the session that launched this process has several threads open")
		}
		thread = m[1]
	}
	if thread == "" {
		return "", errors.New("the session that launched this process has no thread open yet")
	}
	return thread, nil
}

// QueueFile queues a message for a thread with `codex queue`: what stands in
// the queue is the intro followed by @ and the path of a file holding the
// text. `codex queue` takes its message only as an argument, which every user
// of the machine can read while it runs; the file only its owner can.
func QueueFile(ctx context.Context, executable, threadID, intro, text string) error {
	path, err := writeMessage(text)
	if err != nil {
		return fmt.Errorf("write the message file: %w", err)
	}
	cmd := exec.CommandContext(ctx, executable, "queue", "--thread="+threadID, "--message="+intro+" @"+path)
	// The path may be a /proc link, and Codex looks at the name it is
	// started under.
	cmd.Args[0] = "codex"
	if out, err := cmd.CombinedOutput(); err != nil {
		os.Remove(path)
		return errors.Join(fmt.Errorf("codex queue: %w: %s", err, lastLine(string(out))), ctx.Err())
	}
	return nil
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndexByte(s, '\n')+1:]
}

// writeMessage puts the text into a new file only the user can read, and
// removes those that are past their time.
func writeMessage(text string) (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(cache, "harness-transport", "codex")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if info, err := e.Info(); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) > messageLife {
				os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
	f, err := os.CreateTemp(dir, "message-*.md") // 0600
	if err != nil {
		return "", err
	}
	_, err = f.WriteString(text)
	if err := errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
