// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//go:build linux

package cli

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/zoobc/tools/go/zbc"
)

// terminal is a pseudo-terminal: the program gets its other end as standard input and as its controlling terminal.
type terminal struct {
	t             *testing.T
	master, slave *os.File
}

func (p *terminal) ioctl(request uintptr, arg unsafe.Pointer) {
	p.t.Helper()
	conn, err := p.master.SyscallConn()
	if err != nil {
		p.t.Fatal(err)
	}
	var errno syscall.Errno
	if err := conn.Control(func(fd uintptr) { _, _, errno = syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(arg)) }); err != nil || errno != 0 {
		p.t.Fatalf("ioctl %#x: %v %v", request, err, errno)
	}
}

func openTerminal(t *testing.T) *terminal {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("no pseudo-terminal: %v", err)
	}
	p := &terminal{t: t, master: master}
	var unlock, number int32
	p.ioctl(syscall.TIOCSPTLCK, unsafe.Pointer(&unlock))
	p.ioctl(syscall.TIOCGPTN, unsafe.Pointer(&number))
	if p.slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0); err != nil {
		t.Fatalf("no pseudo-terminal: %v", err)
	}
	t.Cleanup(func() {
		p.slave.Close()
		p.master.Close()
	})
	return p
}

// echo: does the terminal show what is typed?
func (p *terminal) echo() bool {
	p.t.Helper()
	var state syscall.Termios
	p.ioctl(syscall.TCGETS, unsafe.Pointer(&state))
	return state.Lflag&syscall.ECHO != 0
}

// shown is what the terminal has shown so far.
func (p *terminal) shown() string {
	p.t.Helper()
	var all []byte
	buf := make([]byte, 4096)
	for {
		if err := p.master.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			p.t.Fatal(err)
		}
		n, err := p.master.Read(buf)
		all = append(all, buf[:n]...)
		if err != nil {
			return string(all)
		}
	}
}

type lines struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lines) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lines) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

func waitFor(t *testing.T, what string, is func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !is(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited 10 seconds for %s", what)
		}
	}
}

// cli-contract.md 1: a key given as '-' is read from standard input, and at a terminal it is not shown. The terminal
// shows what is typed again when the reading ends, however it ends: with the line, with Ctrl-C, with a request to end.
func TestAKeyTypedAtATerminalIsNotShownAndTheTerminalIsPutBack(t *testing.T) {
	var v vec
	for _, x := range loadStrict[vec](t, "transactions-all.json", "vectors") {
		if x.Name == "register-gateway/example" {
			v = x
		}
	}
	def := zbc.CommandByName["register-gateway"]
	if def == nil || v.Name == "" || def.Params[4].Name != "gateway_privkey" || v.Params["gateway_privkey"] == "" {
		t.Fatal("the vector register-gateway/example is not what this test reads")
	}
	typed := v.Params["gateway_privkey"]
	args := vectorArgs(t, v, def, false)
	args[1], args[5] = "-", "-" // the sender's key from ZBC_KEY, the gateway's from the terminal
	for _, end := range []string{"the line", "Ctrl-C", "a request to end"} {
		p := openTerminal(t)
		if !p.echo() {
			t.Fatal("a new terminal shows what is typed")
		}
		cmd := theProgram(t, []string{"ZBC_KEY=" + v.Key}, args...)
		var out, errs lines
		cmd.Stdin, cmd.Stdout, cmd.Stderr = p.slave, &out, &errs
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the prompt", func() bool { return strings.HasSuffix(errs.String(), ": ") })
		waitFor(t, "the terminal to stop showing what is typed", func() bool { return !p.echo() })
		switch end {
		case "the line":
			p.master.WriteString(typed + "\n")
		case "Ctrl-C":
			p.master.WriteString("\x03")
		default:
			cmd.Process.Signal(syscall.SIGTERM)
		}
		err := cmd.Wait()
		status := cmd.ProcessState.Sys().(syscall.WaitStatus)
		if !p.echo() {
			t.Errorf("%s: the terminal is left showing nothing of what is typed", end)
		}
		if shown := p.shown(); strings.Contains(shown, typed) {
			t.Errorf("%s: the terminal showed the key", end)
		}
		switch end {
		case "the line":
			if err != nil || answer(t, out.String())["transaction_hash"] != v.Expected.TransactionHash {
				t.Errorf("the key typed at the terminal: %v, and not the vector's transaction", err)
			}
		case "Ctrl-C":
			if !status.Signaled() || status.Signal() != syscall.SIGINT {
				t.Errorf("Ctrl-C: the run ended with %v, not by the interrupt", err)
			}
		default:
			if !status.Signaled() || status.Signal() != syscall.SIGTERM {
				t.Errorf("a request to end: the run ended with %v, not by it", err)
			}
		}
		if end != "the line" && (out.String() != "" || !strings.HasSuffix(errs.String(), "\n")) {
			t.Errorf("%s: standard output %q, and standard error does not end its line", end, out.String())
		}
	}
}

// The terminal is put back whenever the request to end comes: in the instant the terminal stops showing what is typed,
// and while the line has come and the reading ends.
func TestTheTerminalIsPutBackWheneverTheRunIsEnded(t *testing.T) {
	for i := range 60 {
		p := openTerminal(t)
		cmd := theProgram(t, []string{"ZBC_KEY=" + testKey}, "register-gateway", "-", "a", "b", "c", "-", "--offline", "--genesis", genesis)
		var out, errs lines
		cmd.Stdin, cmd.Stdout, cmd.Stderr = p.slave, &out, &errs
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(10 * time.Second); p.echo(); { // without a pause: the signal comes at once
			if time.Now().After(end) {
				t.Fatal("waited 10 seconds for the terminal to stop showing what is typed")
			}
		}
		if i%2 == 1 { // the line has come: the reading ends while the request to end arrives
			p.master.WriteString("x\n")
			time.Sleep(time.Duration(i) * 5 * time.Microsecond)
		}
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		if !p.echo() {
			t.Fatalf("run %d: the terminal is left showing nothing of what is typed", i)
		}
	}
}

// cli-contract.md 1: at a prompt of --verbose nothing of a private key or of a voucher's QR text is shown while it is
// typed. What is no secret is shown, and after the secret the terminal shows what is typed again.
func TestNoSecretIsShownWhileItIsTypedAtAPrompt(t *testing.T) {
	qr := "ZBCV1:" + genesis[:8] + ":" + testKey
	for _, c := range []struct {
		command string
		typed   []string // one line per prompt; the first is the secret
		code    int
		said    string
	}{
		{"send-zbc", []string{testKey, toAddr, "5"}, 0, "OFFLINE: transaction built and signed, not submitted"},
		{"voucher-claim", []string{qr, toAddr}, 2, "Error: voucher-claim asks the node for the voucher; it does not run --offline"},
	} {
		_, params, _, _ := commandOf(c.command)
		if len(params) != len(c.typed) || (params[0].Kind != "privkey" && params[0].Kind != "voucher") || params[1].Kind != "address" {
			t.Fatalf("%s has other parameters than this test types", c.command)
		}
		p := openTerminal(t)
		cmd := theProgram(t, nil, c.command, "--verbose", "--offline", "--genesis", genesis)
		var out, errs lines
		cmd.Stdin, cmd.Stdout, cmd.Stderr = p.slave, &out, &errs
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		prompted := 0
		for i, line := range c.typed {
			waitFor(t, fmt.Sprintf("prompt %d of %s", i+1, c.command), func() bool { s := errs.String(); return len(s) > prompted && strings.HasSuffix(s, ": ") })
			prompted = len(errs.String())
			waitFor(t, "the terminal to hide, or to show, what is typed", func() bool { return p.echo() == (i > 0) })
			p.master.WriteString(line + "\n")
		}
		err := cmd.Wait()
		if code := cmd.ProcessState.ExitCode(); code != c.code || !strings.Contains(out.String()+errs.String(), c.said) {
			t.Errorf("%s: exit %d (%v): %s%s", c.command, code, err, out.String(), errs.String())
		}
		shown := p.shown()
		if strings.Contains(strings.ToLower(shown), testKey) || strings.Contains(strings.ToLower(out.String()+errs.String()), testKey) {
			t.Errorf("%s: the secret was shown while it was typed, or said afterwards", c.command)
		}
		if !strings.Contains(shown, toAddr) {
			t.Errorf("%s: the address, which is no secret, was not shown while it was typed: %q", c.command, shown)
		}
		if !p.echo() {
			t.Errorf("%s: the terminal is left showing nothing of what is typed", c.command)
		}
	}
}
