//go:build !linux

package cli

func readProxyPassword() (string, error) {
	return reader.ReadString('\n')
}
