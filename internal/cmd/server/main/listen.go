package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"
)

// unixPrefix marks a Unix-socket address for -addr and -http-addr.
const unixPrefix = "unix:"

// listenPolicy decides where the server may listen (citius-server#32, ADR
// 0002 in citius-plans). With auth off the server is local-only: both
// listeners may bind only a loopback address or a Unix socket, unless the
// operator sets -allow-unauthenticated-remote.
type listenPolicy struct {
	authEnabled bool
	allowRemote bool
}

// hostCheckOff reports whether the REST Host check is off: it runs only when
// auth is off and the operator has not allowed remote binds.
func (p listenPolicy) hostCheckOff() bool {
	return p.authEnabled || p.allowRemote
}

// logWarning logs the startup warning when -allow-unauthenticated-remote
// actually loosens something (auth off).
func (p listenPolicy) logWarning(l *log.Logger) {
	if p.authEnabled || !p.allowRemote {
		return
	}
	l.Printf("WARNING: AUTH_ENABLED=false with -allow-unauthenticated-remote: " +
		"the loopback-only bind restriction and the REST DNS-rebinding (Host) check are both off; " +
		"anyone who can reach the listeners can call every RPC without credentials")
}

// checkBind refuses a non-loopback TCP address when auth is off and remote
// binds are not allowed. Unix sockets always pass.
func (p listenPolicy) checkBind(addr string) error {
	if strings.HasPrefix(addr, unixPrefix) {
		if strings.TrimPrefix(addr, unixPrefix) == "" {
			return fmt.Errorf("listen address %q: empty unix socket path", addr)
		}
		return nil
	}
	if p.authEnabled || p.allowRemote {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("listen address %q: %w", addr, err)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("listen address %q is not loopback: with AUTH_ENABLED=false the server "+
			"binds only loopback or unix: sockets (set -allow-unauthenticated-remote to override)", addr)
	}
	return nil
}

// isLoopbackHost reports whether every address host stands for is loopback.
// An empty host (all interfaces) is not.
func isLoopbackHost(host string) bool {
	if host == "" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if !a.IP.IsLoopback() {
			return false
		}
	}
	return true
}

// listen checks addr against the policy and opens the listener. For a Unix
// socket it removes a stale socket file first, sets mode 0600, and the
// returned listener deletes the file when closed.
func (p listenPolicy) listen(addr string) (net.Listener, error) {
	if err := p.checkBind(addr); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(addr, unixPrefix) {
		return net.Listen("tcp", addr)
	}
	path := strings.TrimPrefix(addr, unixPrefix)
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}
	lis, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	// net.UnixListener unlinks the file on Close by default.
	if err := os.Chmod(path, 0o600); err != nil {
		_ = lis.Close()
		return nil, fmt.Errorf("chmod unix socket %s: %w", path, err)
	}
	return lis, nil
}

// removeStaleSocket deletes path if it is a socket nobody is listening on.
// A live socket or any other kind of file is left alone and reported.
func removeStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode().Type() != os.ModeSocket {
		return fmt.Errorf("unix socket path %s exists and is not a socket", path)
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("unix socket %s is in use by another process", path)
	}
	return os.Remove(path)
}
