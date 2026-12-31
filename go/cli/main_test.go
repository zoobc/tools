// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

package cli

import (
	"os"
	"os/exec"
	"testing"
)

// asTheProgram in the environment makes this test program the command line itself: what a test has to see of a
// whole process (its terminal, the signal that ends it) it sees by running itself.
const asTheProgram = "ZBC_CLI_TEST_AS_THE_PROGRAM"

func TestMain(m *testing.M) {
	if os.Getenv(asTheProgram) == "1" {
		os.Exit(Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// theProgram is the command line as a process of its own, with nothing of this run's environment but what is named.
func theProgram(t *testing.T, env []string, args ...string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, args...)
	cmd.Env = append([]string{asTheProgram + "=1"}, env...)
	return cmd
}
