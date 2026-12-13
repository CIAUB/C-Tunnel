//go:build !unix

package tunnel

import "sync"

// LockDir is unused where tunnels cannot run.
var LockDir = ""

func lockTunnel(string) (func(), error) { return func() {}, nil }

func lockFile(string) (func(), error) { return func() {}, nil }

var stateCommitMu sync.Mutex

func lockStateCommit(string) (func(), error) { stateCommitMu.Lock(); return stateCommitMu.Unlock, nil }
