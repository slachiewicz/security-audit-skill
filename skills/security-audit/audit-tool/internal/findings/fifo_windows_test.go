//go:build windows

package findings

import "errors"

func makeFIFO(string) error { return errors.New("no FIFOs on Windows") }
