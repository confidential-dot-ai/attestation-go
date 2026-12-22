//go:build linux || darwin || freebsd || solaris

package remote

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// serveHealth answers /health on a new socket at path and counts the requests.
func serveHealth(t *testing.T, path string) *atomic.Int32 {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	var hits atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(HealthResponse{Status: "ok"})
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return &hits
}

func TestSocketPeerUID(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "attest.sock")
	serveHealth(t, sock)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	uid, err := socketPeerUID(conn.(*net.UnixConn))
	if err != nil {
		t.Fatalf("socketPeerUID() error: %v", err)
	}
	if int64(uid) != int64(os.Getuid()) {
		t.Errorf("socketPeerUID() = %d, want this process's uid %d", uid, os.Getuid())
	}
}

// An actor who can write the socket's directory swaps in their own socket
// after the path checks pass. The connection must be refused on its peer's uid.
func TestSocketSwappedAfterCheckIsRefused(t *testing.T) {
	const impostorUID = 4242
	if os.Getuid() == impostorUID {
		t.Skip("test process runs as the impostor's uid")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "attest.sock")
	serveHealth(t, sock)
	impostorPath := filepath.Join(dir, "impostor.sock")
	impostorHits := serveHealth(t, impostorPath)

	var swap atomic.Bool
	d := socketDialer{
		path: sock,
		// The impostor runs as this test's uid, so stand in the uid of a
		// separate user for connections that reach its listener.
		peerUID: func(conn *net.UnixConn) (uint32, error) {
			if conn.RemoteAddr().String() == impostorPath {
				return impostorUID, nil
			}
			return socketPeerUID(conn)
		},
		beforeConnect: func() {
			if swap.Load() {
				if err := os.Rename(impostorPath, sock); err != nil {
					t.Error(err)
				}
			}
		},
	}
	c := Client{baseURL: "http://unix", httpClient: &http.Client{Transport: d.transport(), Timeout: requestTimeout}}

	if _, err := c.Health(context.Background()); err != nil {
		t.Fatalf("Health before the swap: %v", err)
	}
	swap.Store(true)
	_, err := c.Health(context.Background())
	if err == nil {
		t.Fatal("Health after the socket was swapped = nil, want an error")
	}
	if msg := err.Error(); !strings.Contains(msg, sock) || !strings.Contains(msg, "uid 4242") {
		t.Errorf("Health after the swap = %q, want it to name %q and uid 4242", msg, sock)
	}
	if n := impostorHits.Load(); n != 0 {
		t.Errorf("impostor served %d requests, want 0", n)
	}
}
