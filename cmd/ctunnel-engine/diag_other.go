//go:build !linux

package main

import (
	"context"
	"io"
)

func startDiagSignalHandler(context.Context, io.Writer) func() {
	return func() {}
}
