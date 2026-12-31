// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

//go:build !linux && !darwin

package cli

import "os"

// canHideTyping: this program cannot switch the terminal's echo off here, so it reads no secret from a terminal.
var canHideTyping = false

// echoOff does nothing here, and is not reached for a secret: readLine refuses first.
func echoOff(*os.File) func() { return func() {} }
