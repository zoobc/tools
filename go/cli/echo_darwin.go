// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//go:build darwin

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

// canHideTyping: this program can switch the terminal's echo off here.
var canHideTyping = true

// echoOff stops the terminal from showing what is typed; the function returned puts it back.
func echoOff(f *os.File) func() {
	var old syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGETA, uintptr(unsafe.Pointer(&old))); e != 0 {
		return func() {}
	}
	quiet := old
	quiet.Lflag &^= syscall.ECHO
	syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCSETA, uintptr(unsafe.Pointer(&quiet)))
	return func() {
		syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCSETA, uintptr(unsafe.Pointer(&old)))
	}
}
