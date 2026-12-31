// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package cli

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// untilInterrupted watches for an interrupt (Ctrl-C) and a request to end, until the function it returns is called.
// An interrupt in that time runs undo and then ends the run as the same interrupt would have ended it without the
// watch. Once the returned function has come back undo never runs: an interrupt that arrived just then still ends
// the run. A signal the program was started to ignore stays ignored.
func untilInterrupted(undo func()) (over func()) {
	var watched []os.Signal
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM} {
		if !signal.Ignored(s) {
			watched = append(watched, s)
		}
	}
	if len(watched) == 0 {
		return func() {}
	}
	var mu sync.Mutex
	ended := false
	got, done := make(chan os.Signal, 1), make(chan struct{})
	signal.Notify(got, watched...)
	go func() {
		select {
		case s := <-got:
			mu.Lock() // kept while undo runs and the run ends, so that over cannot come back in between
			if !ended {
				undo()
			}
			dieBy(s)
		case <-done:
			select {
			case s := <-got: // it came while the watch ended
				dieBy(s)
			default:
			}
		}
	}()
	return func() {
		mu.Lock()
		defer mu.Unlock()
		if !ended {
			ended = true
			signal.Stop(got)
			close(done)
		}
	}
}

// dieBy ends the run by the signal itself, so that the shell sees an interrupted program; where a program cannot
// signal itself, by the exit code a shell gives such an end (130 for an interrupt).
func dieBy(s os.Signal) {
	signal.Reset(s)
	if p, err := os.FindProcess(os.Getpid()); err == nil && p.Signal(s) == nil {
		time.Sleep(2 * time.Second)
	}
	code := 1
	if n, ok := s.(syscall.Signal); ok {
		code = 128 + int(n)
	}
	os.Exit(code)
}
