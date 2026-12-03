// Package sftp runs the SFTP subsystem on an SSH channel. The working
// directory is the user's home, but this is not a chroot: absolute paths
// outside the home are reachable exactly as the serving uid can reach them.
package sftp

import (
	"io"

	pkgsftp "github.com/pkg/sftp"
)

// Serve runs an SFTP server on ch with home as its working directory. It
// returns when the client closes the session. The caller owns closing ch and
// sending the exit status, so this does not close the channel itself.
func Serve(ch io.ReadWriteCloser, home string) error {
	srv, err := pkgsftp.NewServer(ch, pkgsftp.WithServerWorkingDirectory(home))
	if err != nil {
		return err
	}
	return srv.Serve()
}
