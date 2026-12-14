package main

import (
	"bytes"
	"log"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TC-12 (citius-server#32): with auth off, only loopback or a Unix socket may be bound.
func TestListenPolicy_AuthOffLoopbackOnly(t *testing.T) {
	p := listenPolicy{authEnabled: false}
	for _, addr := range []string{":50051", "0.0.0.0:50051", "[::]:50051", "192.168.1.10:50051", "10.0.0.1:0"} {
		require.Error(t, p.checkBind(addr), addr)
	}
	for _, addr := range []string{"127.0.0.1:50051", "[::1]:50051", "localhost:50051", "unix:/tmp/citius.sock"} {
		require.NoError(t, p.checkBind(addr), addr)
	}
}

// TC-13: -allow-unauthenticated-remote allows a wide bind and says that both
// the bind restriction and the Host check are off; auth on allows any bind.
func TestListenPolicy_AllowRemote(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)

	p := listenPolicy{authEnabled: false, allowRemote: true}
	require.NoError(t, p.checkBind("0.0.0.0:50051"))
	p.logWarning(logger)
	require.Contains(t, buf.String(), "bind restriction")
	require.Contains(t, buf.String(), "DNS-rebinding")
	require.True(t, p.hostCheckOff())

	buf.Reset()
	on := listenPolicy{authEnabled: true}
	require.NoError(t, on.checkBind("0.0.0.0:50051"))
	require.NoError(t, on.checkBind(":50051"))
	on.logWarning(logger)
	require.Empty(t, buf.String())
	require.True(t, on.hostCheckOff())

	off := listenPolicy{}
	off.logWarning(logger)
	require.Empty(t, buf.String())
	require.False(t, off.hostCheckOff())
}

// TC-14: a Unix socket gets mode 0600, a stale file is replaced, and the file
// is gone after the listener closes.
func TestUnixSocket(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.sock")

	// A stale socket left by a crashed server: bound, then the fd leaked
	// without unlinking.
	stale, err := net.Listen("unix", path)
	require.NoError(t, err)
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	require.NoError(t, stale.Close())
	_, err = os.Stat(path)
	require.NoError(t, err, "stale socket file should remain")

	lis, err := listenPolicy{}.listen("unix:" + path)
	require.NoError(t, err)
	fi, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.ModeSocket, fi.Mode().Type())
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())

	require.NoError(t, lis.Close())
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err), "socket file should be removed on close")
}

// A live socket is not stale: a second server must not steal it.
func TestUnixSocket_LiveNotReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	first, err := listenPolicy{}.listen("unix:" + path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = first.Close() })

	_, err = listenPolicy{}.listen("unix:" + path)
	require.Error(t, err)
}

// A regular file at the socket path is never deleted.
func TestUnixSocket_RegularFileNotRemoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.sock")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	_, err := listenPolicy{}.listen("unix:" + path)
	require.Error(t, err)
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "x", string(b))
}

func TestListen_TCPRefusedBeforeBind(t *testing.T) {
	_, err := listenPolicy{}.listen("0.0.0.0:0")
	require.Error(t, err)
	lis, err := listenPolicy{}.listen("127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, lis.Close())
}
