// Package remote is the Go client for attestation-api, the HTTP service that
// produces and verifies TEE evidence on a confidential host (the attestation-rs
// binary). It is remote in the sense that the evidence is produced and checked
// by another process, reached over a socket or an HTTP address.
//
// The service exposes three endpoints, wrapped here as [Client.Attest],
// [Client.Verify] and [Client.Health]. Most callers want neither raw endpoint
// but [Client.VerifyEvidence], which posts to /verify and then fails closed on
// the verdict and on the caller's reference values — the endpoint returns a
// report, not a decision, and a caller that reads the report without gating on
// it accepts any evidence the service could parse. [Client.VerifyPolicies]
// sends the service's own policy contract instead.
//
// # Choosing an address
//
// The /verify verdict is not signed, so the client trusts whatever answers.
// Prefer a Unix-domain socket inside the trust boundary:
//
//	c := remote.NewClient("unix:///run/attestation/attest.sock")
//
// A routable HTTP address lets anything that can influence name resolution or
// routing answer in the service's place. Every request opens a new connection
// and admits it only if the kernel reports that the process serving it runs as
// root or as this process's uid. That peer check is the trust boundary: it is
// made about the connection itself, so it holds even if the socket path is
// swapped between the checks and the connect. The socket file's type, mode and
// owner are checked before each connect too, for clearer errors. On platforms
// with no peer-credential call, a "unix://" address fails closed.
//
// # Platform neutrality
//
// Nothing here asks the caller which TEE it is on. Platform tags travel as
// teetypes.PlatformType and are compared by family, so the cloud overlays
// (az-*, gcp-*) route like their bare-metal counterparts, and an unknown tag
// fails closed instead of falling through to another platform's rules.
//
// # Testing
//
// The mockapi subpackage serves a stub attestation-api, so a test drives
// a real Client without a confidential host.
package remote

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/confidential-dot-ai/attestation-go/attestation/teetypes"
)

// maxErrorBodyBytes caps how much of a non-2xx body is read into an error. The
// body can come from an unhealthy or untrusted endpoint and flows into error
// strings and logs.
const maxErrorBodyBytes = 8 << 10

// maxResponseBytes caps a 2xx body. The largest response is /attest, whose
// evidence fields the verifiers bound at teetypes.MaxEvidenceFieldSize; a
// TPM-bearing envelope carries a few, plus JSON framing.
const maxResponseBytes = 4 * teetypes.MaxEvidenceFieldSize

// requestTimeout bounds one call; the peer decides whether it ever answers.
const requestTimeout = 60 * time.Second

// socketDialTimeout bounds the connect to a local socket, which is either
// immediate or not happening.
const socketDialTimeout = 5 * time.Second

// Client calls one attestation-api instance. The zero value is not usable;
// build one with [NewClient] or [NewClientWithHTTP].
type Client struct {
	baseURL    string
	httpClient *http.Client
}

// NewClient returns a client for baseURL.
//
// A "unix:///path/to/attest.sock" address routes every request over that local
// socket instead of a routable HTTP address; see the package documentation for
// why that is the safer default.
func NewClient(baseURL string) Client {
	return NewClientWithHTTP(baseURL, &http.Client{Timeout: requestTimeout})
}

// NewClientWithHTTP is [NewClient] with a caller-supplied HTTP client, for
// custom timeouts, instrumentation or a test transport.
//
// A "unix://" address keeps the supplied client — its Timeout still bounds each
// request — and swaps only the transport: a TCP transport cannot reach a Unix
// socket, so the caller's would silently fail.
func NewClientWithHTTP(baseURL string, httpClient *http.Client) Client {
	if socket, ok := strings.CutPrefix(baseURL, "unix://"); ok {
		c := *httpClient
		c.Transport = socketTransport(socket)
		return Client{baseURL: "http://unix", httpClient: &c}
	}
	return Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		httpClient: httpClient,
	}
}

// socketTransport opens a new connection to socketPath for every request and
// admits it only if its peer runs as root or as this process's uid. Keep-alive
// is off: a pooled connection would outlive the check that admitted it.
func socketTransport(socketPath string) *http.Transport {
	return socketDialer{path: socketPath, peerUID: socketPeerUID}.transport()
}

type socketDialer struct {
	path    string
	peerUID func(*net.UnixConn) (uint32, error)
	// beforeConnect, when set, runs between the pre-dial check and the connect.
	beforeConnect func()
}

func (d socketDialer) transport() *http.Transport {
	return &http.Transport{DisableKeepAlives: true, DialContext: d.dial}
}

func (d socketDialer) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if err := validateSocket(d.path); err != nil {
		return nil, err
	}
	if d.beforeConnect != nil {
		d.beforeConnect()
	}
	dialer := net.Dialer{Timeout: socketDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", d.path)
	if err != nil {
		return nil, err
	}
	if err := d.checkPeer(conn); err != nil {
		_ = conn.Close() // The refusal is the error worth returning.
		return nil, err
	}
	return conn, nil
}

// checkPeer is the trust boundary of a "unix://" client: the path checks run
// before the connect and cannot vouch for the socket actually reached.
func (d socketDialer) checkPeer(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("attestation-api socket %q: connection is a %T, not a Unix socket", d.path, conn)
	}
	uid, err := d.peerUID(unixConn)
	if err != nil {
		return fmt.Errorf("attestation-api socket %q: read peer credentials: %w", d.path, err)
	}
	if !trustedUID(uid, os.Getuid()) {
		return fmt.Errorf("attestation-api socket %q is served by uid %d (want root or this process's uid)", d.path, uid)
	}
	return nil
}

// trustedUID reports whether uid is root or self, the only users that can
// serve or own the socket.
func trustedUID(uid uint32, self int) bool {
	return uid == 0 || int64(uid) == int64(self)
}

// validateSocket asserts socketPath is a real socket (not a symlink to one),
// not world-writable, and owned by root or by this process. It reads the path,
// not the connection, so it is not the security boundary: [socketDialer.checkPeer]
// is. It runs first because its errors name the misconfiguration.
func validateSocket(socketPath string) error {
	if !filepath.IsAbs(socketPath) {
		return fmt.Errorf("attestation-api socket %q must be an absolute path", socketPath)
	}
	fi, err := os.Lstat(socketPath)
	if err != nil {
		return fmt.Errorf("stat attestation-api socket %q: %w", socketPath, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("attestation-api socket %q is not a socket (mode %s)", socketPath, fi.Mode())
	}
	if fi.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("attestation-api socket %q is world-writable (mode %#o)", socketPath, fi.Mode().Perm())
	}
	return checkSocketOwner(fi, socketPath)
}

// Health calls GET /health.
func (c Client) Health(ctx context.Context) (HealthResponse, error) {
	var out HealthResponse
	if err := c.getJSON(ctx, "/health", &out); err != nil {
		return HealthResponse{}, err
	}
	return out, nil
}

// Attest calls POST /attest, returning evidence that binds req.ReportData.
func (c Client) Attest(ctx context.Context, req AttestRequest) (AttestResponse, error) {
	var out AttestResponse
	if err := c.postJSON(ctx, "/attest", req, &out); err != nil {
		return AttestResponse{}, err
	}
	return out, nil
}

// Verify calls POST /verify and returns the service's report verbatim.
//
// The report is not a decision: it says what the evidence contained, including
// when the signature did not check out. Use [Client.VerifyEnforced] or
// [Client.VerifyEvidence] unless you are enforcing the verdict yourself.
func (c Client) Verify(ctx context.Context, req VerifyRequest) (VerifyResponse, error) {
	var out VerifyResponse
	if err := c.postJSON(ctx, "/verify", req, &out); err != nil {
		return VerifyResponse{}, err
	}
	return out, nil
}

func (c Client) getJSON(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	return c.doAndDecode(req, out)
}

func (c Client) postJSON(ctx context.Context, path string, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("marshal request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.doAndDecode(req, out)
}

func (c Client) doAndDecode(req *http.Request, out any) error {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return &RequestError{Err: err}
	}
	// The body is drained by the decoder below or capped on the error path;
	// the close error tells the caller nothing they can act on.
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		var errResp ErrorResponse
		if json.Unmarshal(body, &errResp) == nil {
			return &APIError{Status: resp.StatusCode, Response: errResp}
		}
		return &UnexpectedError{Status: resp.StatusCode, Text: string(body)}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out)
}

// RequestError is a transport-level failure: the request never got an answer.
type RequestError struct {
	Err error
}

func (e *RequestError) Error() string {
	return fmt.Sprintf("attestation-api request failed: %s", e.Err)
}

func (e *RequestError) Unwrap() error { return e.Err }

// APIError is a structured non-2xx response from the service.
type APIError struct {
	Status   int
	Response ErrorResponse
}

func (e *APIError) Error() string {
	return fmt.Sprintf("attestation-api error (%d): %s", e.Status, e.Response.Message)
}

// UnexpectedError is a non-2xx response whose body was not the service's
// error shape, so it likely came from something other than the service.
type UnexpectedError struct {
	Status int
	Text   string
}

func (e *UnexpectedError) Error() string {
	return fmt.Sprintf("attestation-api unexpected response (%d): %s", e.Status, e.Text)
}
