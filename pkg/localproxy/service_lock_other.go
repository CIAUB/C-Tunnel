//go:build !linux

package localproxy

func lockServiceDir() (func(), error) {
	return func() {}, nil
}
