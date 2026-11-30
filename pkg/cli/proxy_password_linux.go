package cli

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func readProxyPassword() (string, error) {
	fd := int(os.Stdin.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if errors.Is(err, unix.ENOTTY) {
		return reader.ReadString('\n')
	}
	if err != nil {
		return "", err
	}
	hidden := *original
	hidden.Lflag &^= unix.ECHO | unix.ECHONL
	if err := unix.IoctlSetTermios(fd, unix.TCSETS, &hidden); err != nil {
		return "", err
	}
	line, readErr := reader.ReadString('\n')
	restoreErr := unix.IoctlSetTermios(fd, unix.TCSETS, original)
	fmt.Println()
	return line, errors.Join(readErr, restoreErr)
}
