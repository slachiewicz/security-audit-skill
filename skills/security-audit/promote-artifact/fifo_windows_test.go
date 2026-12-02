//go:build windows

package main

import "testing"

func mkfifo(t *testing.T, _ string) { t.Helper(); t.Skip("no FIFOs on Windows") }
