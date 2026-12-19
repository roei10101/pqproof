// tls-probe: TLS handshakes with Go's crypto/tls, reported as JSON.
//
// This is a pqassay reference peer with two modes:
//
//   - client (-connect host:port): connects once to the application under
//     test and prints one JSON object describing the handshake.
//   - server (-accept port -cert file -key file): accepts connections from
//     the application until it is stopped, prints "ACCEPT" on stderr once
//     it is listening, and prints one JSON object per handshake.
//
// Both modes use the default configuration of Go's crypto/tls, or the
// groups given by -groups. The exit status is 0 whenever a result was
// printed, including for a failed handshake; the JSON says whether it
// succeeded.
//
// The same JSON format is printed by every non-OpenSSL reference peer:
//
//	{"peer": "...", "ok": true, "version": "TLSv1.3", "group": "X25519MLKEM768",
//	 "cipher": "...", "hello_retry_request": false, "error": ""}
//
// With -split-first-write N (client mode), the first write on the connection,
// which is the ClientHello, goes out as two TCP segments: the first N bytes,
// then the rest after a pause. Real hybrid ClientHellos (about 1.5 KB and
// more) often arrive in two segments; a server or proxy that expects the
// whole ClientHello from one read fails on them (see tldr.fail).
//
// With -bench N (client mode), the probe measures the cost of N full
// handshakes instead and prints the timing and byte counts (bench.go).
//
// In client mode the certificate is not verified, like `openssl s_client`
// without -verify_return_error: pqassay judges key exchange, not the
// certificate. With -client-cert and -client-key it presents a client
// certificate when the server asks for one (mTLS), and waits briefly after
// the handshake for the server to reject it.
package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

type result struct {
	Peer              string `json:"peer"`
	OK                bool   `json:"ok"`
	Version           string `json:"version,omitempty"`
	Group             string `json:"group,omitempty"`
	Cipher            string `json:"cipher,omitempty"`
	HelloRetryRequest bool   `json:"hello_retry_request"`
	Error             string `json:"error,omitempty"`
}

// Names as in the IANA TLS Supported Groups registry, which are also the
// names OpenSSL prints for these groups.
var groupNames = map[tls.CurveID]string{
	tls.X25519:             "X25519",
	tls.CurveP256:          "secp256r1",
	tls.CurveP384:          "secp384r1",
	tls.CurveP521:          "secp521r1",
	tls.X25519MLKEM768:     "X25519MLKEM768",
	tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
	tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
}

func groupName(id tls.CurveID) string {
	if name, ok := groupNames[id]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", uint16(id))
}

func parseGroups(list string) ([]tls.CurveID, error) {
	var ids []tls.CurveID
	for _, name := range strings.Split(list, ":") {
		found := false
		for id, n := range groupNames {
			if strings.EqualFold(n, name) {
				ids = append(ids, id)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("unsupported group %q", name)
		}
	}
	return ids, nil
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	}
	return fmt.Sprintf("0x%04x", v)
}

func describe(state tls.ConnectionState, res *result) {
	res.OK = state.HandshakeComplete
	res.Version = versionName(state.Version)
	res.Group = groupName(state.CurveID)
	res.Cipher = tls.CipherSuiteName(state.CipherSuite)
	res.HelloRetryRequest = state.HelloRetryRequest
}

func printResult(res result) {
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}

// answer behaves like openssl s_server -www after the handshake: it reads
// the client's request (until a blank line, the end of the stream or a
// short timeout), answers with one line and closes the connection. Closing
// before the client has sent its request would make the client's write
// fail, which pqassay would wrongly blame on the client.
func answer(conn *tls.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var request []byte
	buf := make([]byte, 4096)
	for len(request) < 16384 && !bytes.Contains(request, []byte("\n\r\n")) &&
		!bytes.Contains(request, []byte("\n\n")) {
		n, err := conn.Read(buf)
		request = append(request, buf[:n]...)
		if err != nil {
			break
		}
	}
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte("HTTP/1.0 200 OK\r\n\r\npqassay tls-probe\n"))
	_ = conn.CloseWrite()
}

// serve accepts connections until the process is stopped and reports each
// handshake. A connection that sends no ClientHello within the timeout is
// reported as a failed handshake too.
func serve(port int, certFile, keyFile string, curves []tls.CurveID, timeout time.Duration) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, CurvePreferences: curves}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "ACCEPT")
	for {
		raw, err := ln.Accept()
		if err != nil {
			return err
		}
		res := result{Peer: runtime.Version() + " crypto/tls"}
		conn := tls.Server(raw, cfg)
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if err := conn.Handshake(); err != nil {
			res.Error = err.Error()
		} else {
			describe(conn.ConnectionState(), &res)
			answer(conn)
		}
		_ = conn.Close()
		printResult(res)
	}
}

func main() {
	connect := flag.String("connect", "", "client mode: host:port of the server")
	accept := flag.Int("accept", 0, "server mode: port to listen on")
	certFile := flag.String("cert", "", "server mode: PEM certificate chain")
	keyFile := flag.String("key", "", "server mode: PEM private key")
	serverName := flag.String("servername", "", "SNI host name (default: the host of -connect)")
	groups := flag.String("groups", "", "colon-separated groups to offer, in order (default: Go's defaults)")
	timeout := flag.Duration("timeout", 10*time.Second, "connect and handshake timeout")
	clientCert := flag.String("client-cert", "", "client mode: PEM certificate chain to present when the server asks for one (mTLS)")
	clientKey := flag.String("client-key", "", "client mode: PEM private key for -client-cert")
	splitAt := flag.Int("split-first-write", 0, "client mode: send the ClientHello as two TCP segments, the first this many bytes")
	bench := flag.Int("bench", 0, "client mode: run this many full handshakes and print their median and p95 time and the handshake bytes (see bench.go)")
	share := flag.String("hybrid-share", "", "client mode: send one hand-built ClientHello with a valid, bad-coefficient or short X25519MLKEM768 share and report the answer (see hybridshare.go); server mode (with -accept): answer each ClientHello with a hand-built ServerHello carrying a valid, short or zero-x25519 share (see servershare.go)")
	flag.Parse()

	if *share != "" && *accept != 0 {
		if err := serveServerShare(*accept, *share, *timeout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}

	if *share != "" {
		name := *serverName
		if name == "" {
			name, _, _ = net.SplitHostPort(*connect)
		}
		os.Exit(runHybridShare(*connect, name, *share, *timeout))
	}

	if *accept != 0 {
		var curves []tls.CurveID
		var err error
		if *groups != "" {
			if curves, err = parseGroups(*groups); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
		}
		if err := serve(*accept, *certFile, *keyFile, curves, *timeout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}

	res := result{Peer: runtime.Version() + " crypto/tls"}
	defer func() { printResult(res) }()

	host, _, err := net.SplitHostPort(*connect)
	if err != nil {
		res.Error = "invalid -connect: " + err.Error()
		return
	}
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: host}
	if *serverName != "" {
		cfg.ServerName = *serverName
	}
	if *groups != "" {
		if cfg.CurvePreferences, err = parseGroups(*groups); err != nil {
			res.Error = err.Error()
			return
		}
	}

	if *clientCert != "" {
		pair, err := tls.LoadX509KeyPair(*clientCert, *clientKey)
		if err != nil {
			res.Error = "client certificate: " + err.Error()
			return
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	if *bench > 0 {
		out, _ := json.Marshal(runBench(*connect, cfg, *bench, *timeout, res.Peer))
		fmt.Println(string(out))
		os.Exit(0)
	}

	dialer := &net.Dialer{Timeout: *timeout}
	raw, err := dialer.Dial("tcp", *connect)
	if err != nil {
		res.Error = err.Error()
		return
	}
	raw.SetDeadline(time.Now().Add(*timeout))
	conn := tls.Client(&splitConn{Conn: raw, at: *splitAt, pause: 200 * time.Millisecond}, cfg)
	defer conn.Close()
	if err := conn.Handshake(); err != nil {
		res.Error = err.Error()
		return
	}
	if *clientCert != "" {
		// In TLS 1.3 the client's handshake ends before the server has
		// checked its certificate; a server that rejects it says so with an
		// alert right after. Wait for one, briefly: no alert means accepted.
		if err := awaitRejection(conn, 3*time.Second); err != nil {
			res.Error = "server rejected the client certificate: " + err.Error()
			return
		}
	}
	describe(conn.ConnectionState(), &res)
}

// awaitRejection reads from conn until the deadline. It returns the error
// if the server sent an alert; a timeout, data or a clean close mean the
// server accepted the connection.
func awaitRejection(conn *tls.Conn, wait time.Duration) error {
	conn.SetReadDeadline(time.Now().Add(wait))
	_, err := conn.Read(make([]byte, 1))
	var netErr net.Error
	if err == nil || err == io.EOF || (errors.As(err, &netErr) && netErr.Timeout()) {
		return nil
	}
	return err
}

// splitConn sends its first Write in two parts, with a pause in between, so
// they reach the server as separate TCP segments (Go sets TCP_NODELAY).
type splitConn struct {
	net.Conn
	at    int
	pause time.Duration
	done  bool
}

func (c *splitConn) Write(b []byte) (int, error) {
	if c.done || c.at <= 0 || len(b) <= c.at {
		return c.Conn.Write(b)
	}
	c.done = true
	n, err := c.Conn.Write(b[:c.at])
	if err != nil {
		return n, err
	}
	time.Sleep(c.pause)
	m, err := c.Conn.Write(b[c.at:])
	return n + m, err
}

func init() {
	// Errors from flag parsing go to stderr; keep stdout for the JSON only.
	flag.CommandLine.SetOutput(os.Stderr)
}
