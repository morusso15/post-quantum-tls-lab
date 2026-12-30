// Go crypto/tls peer for the cross-library interop probes.
// One-shot client or server on loopback, strict verification, TLS 1.3 only,
// fresh connection, actual negotiated group read from the request socket.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	goruntime "runtime"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	stackName   = "go"
	eventSchema = "pqcutover.interop.event.v1"
	maxHeader   = 8192
	maxBody     = 512
	httpCap     = maxHeader + maxBody
)

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type event struct {
	Schema        string `json:"schema"`
	EventType     string `json:"event_type"`
	Side          string `json:"side"`
	Stack         string `json:"stack"`
	RequestID     string `json:"request_id,omitempty"`
	ObservationID string `json:"observation_id,omitempty"`
	TLSVersion    string `json:"tls_version,omitempty"`
	Group         string `json:"group,omitempty"`
	Stage         string `json:"stage,omitempty"`
	Reason        string `json:"reason,omitempty"`
	ObservedAt    string `json:"observed_at"`
}

func emit(ev event) {
	ev.Schema = eventSchema
	ev.Stack = stackName
	ev.ObservedAt = time.Now().UTC().Format("2006-01-02T15:04:05Z")
	b, err := json.Marshal(ev)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = os.Stdout.Write(b)
}

func emitError(side, rid, stage, reason string) {
	emit(event{EventType: "transport_error", Side: side, RequestID: rid, Stage: stage, Reason: reason})
}

func emitObservation(side, rid, oid, version, group string) {
	emit(event{
		EventType:     "handshake_observation",
		Side:          side,
		RequestID:     rid,
		ObservationID: oid,
		TLSVersion:    version,
		Group:         group,
	})
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

func timeoutValue() time.Duration {
	n, err := strconv.Atoi(envOr("PQ_TIMEOUT_MS", "5000"))
	if err != nil || n < 100 || n > 60000 {
		n = 5000
	}
	return time.Duration(n) * time.Millisecond
}

func newUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

func parseGroups(spec string) ([]tls.CurveID, error) {
	if spec == "" {
		return nil, fmt.Errorf("empty group list")
	}
	seen := map[tls.CurveID]bool{}
	var groups []tls.CurveID
	for _, name := range strings.Split(spec, ":") {
		var id tls.CurveID
		switch name {
		case "X25519MLKEM768":
			id = tls.X25519MLKEM768
		case "X25519":
			id = tls.X25519
		default:
			return nil, fmt.Errorf("unsupported group %q", name)
		}
		if seen[id] {
			return nil, fmt.Errorf("duplicate group %q", name)
		}
		seen[id] = true
		groups = append(groups, id)
	}
	return groups, nil
}

func curveName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.X25519:
		return "X25519"
	default:
		return fmt.Sprintf("0x%04x", uint16(id))
	}
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func contentLength(header []byte) (int, error) {
	text := string(header)
	lines := strings.Split(text, "\r\n")
	if len(lines) == 0 {
		return 0, fmt.Errorf("malformed_header")
	}
	found := false
	cl := 0
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			return 0, fmt.Errorf("malformed_header")
		}
		name := strings.ToLower(line[:idx])
		val := strings.Trim(line[idx+1:], " \t")
		if name == "content-length" {
			if found {
				return 0, fmt.Errorf("duplicate_header")
			}
			if !allDigits(val) {
				return 0, fmt.Errorf("invalid_content_length")
			}
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return 0, fmt.Errorf("invalid_content_length")
			}
			found = true
			cl = n
		}
	}
	if !found {
		return 0, fmt.Errorf("missing_content_length")
	}
	return cl, nil
}

func readHTTP(r io.Reader) ([]byte, int, error) {
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 4096)
	headerLen := -1
	total := -1
	delim := []byte("\r\n\r\n")
	for {
		if headerLen < 0 {
			if idx := bytes.Index(buf, delim); idx >= 0 {
				hl := idx + 4
				cl, err := contentLength(buf[:hl])
				if err != nil {
					return nil, 0, err
				}
				if cl > maxBody {
					return nil, 0, fmt.Errorf("body_too_large")
				}
				headerLen = hl
				total = hl + cl
			}
		}
		if total >= 0 && len(buf) >= total {
			return buf[:total], headerLen, nil
		}
		if len(buf) >= httpCap {
			return nil, 0, fmt.Errorf("http_too_large")
		}
		n, err := r.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) > httpCap {
				return nil, 0, fmt.Errorf("http_too_large")
			}
		}
		if err != nil {
			return nil, 0, err
		}
		if n == 0 {
			return nil, 0, fmt.Errorf("unexpected_eof")
		}
	}
}

func parseResponse(buf []byte, headerLen int) (int, []byte, error) {
	if headerLen < 12 || headerLen > len(buf) {
		return 0, nil, fmt.Errorf("malformed_response")
	}
	header := string(buf[:headerLen])
	lines := strings.Split(header, "\r\n")
	if len(lines) == 0 {
		return 0, nil, fmt.Errorf("bad_status_line")
	}
	status := lines[0]
	if len(status) < 12 || !strings.HasPrefix(status, "HTTP/1.1 ") {
		return 0, nil, fmt.Errorf("bad_status_line")
	}
	codeStr := status[9:12]
	if !allDigits(codeStr) {
		return 0, nil, fmt.Errorf("bad_status_line")
	}
	if len(status) > 12 && status[12] != ' ' && status[12] != '\r' {
		return 0, nil, fmt.Errorf("bad_status_line")
	}
	code, err := strconv.Atoi(codeStr)
	if err != nil {
		return 0, nil, fmt.Errorf("bad_status_line")
	}
	seen := map[string]bool{}
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 || idx == len(line) {
			return 0, nil, fmt.Errorf("malformed_response_header")
		}
		name := strings.ToLower(line[:idx])
		val := strings.Trim(line[idx+1:], " \t")
		if val == "" || len(val) > 128 {
			return 0, nil, fmt.Errorf("malformed_response_header")
		}
		for i := 0; i < len(val); i++ {
			if val[i] < 0x20 || val[i] >= 0x7f {
				return 0, nil, fmt.Errorf("malformed_response_header")
			}
		}
		switch name {
		case "content-length", "content-type", "connection":
			if seen[name] {
				return 0, nil, fmt.Errorf("duplicate_header")
			}
			seen[name] = true
		default:
			return 0, nil, fmt.Errorf("unknown_response_header")
		}
		if name == "content-length" {
			if !allDigits(val) {
				return 0, nil, fmt.Errorf("invalid_content_length")
			}
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 || n > maxBody {
				return 0, nil, fmt.Errorf("invalid_content_length")
			}
			if n != len(buf)-headerLen {
				return 0, nil, fmt.Errorf("content_length_mismatch")
			}
		}
	}
	if !seen["content-length"] {
		return 0, nil, fmt.Errorf("missing_content_length")
	}
	return code, buf[headerLen:], nil
}

func parseRequest(buf []byte, headerLen int) (string, string) {
	if headerLen < 4 || headerLen > len(buf) {
		return "", "malformed_request"
	}
	header := string(buf[:headerLen])
	lines := strings.Split(header, "\r\n")
	if len(lines) == 0 || lines[0] != "POST /probe HTTP/1.1" {
		return "", "bad_request_line"
	}
	haveHost, haveID, haveCL, haveConn := false, false, false, false
	reqID := ""
	declaredCL := -1
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			return "", "obs_fold_not_allowed"
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 || idx == len(line) {
			return "", "malformed_header"
		}
		name := line[:idx]
		for i := 0; i < len(name); i++ {
			if name[i] <= 0x20 || name[i] >= 0x7f {
				return "", "malformed_header_name"
			}
		}
		val := strings.Trim(line[idx+1:], " \t")
		if val == "" || len(val) > 128 {
			return "", "malformed_header_value"
		}
		for i := 0; i < len(val); i++ {
			if val[i] < 0x20 || val[i] >= 0x7f {
				return "", "malformed_header_value"
			}
		}
		switch {
		case strings.EqualFold(name, "Host"):
			if haveHost {
				return "", "duplicate_header"
			}
			haveHost = true
		case strings.EqualFold(name, "X-Request-ID"):
			if haveID {
				return "", "duplicate_request_id"
			}
			if !uuidRE.MatchString(val) {
				return "", "invalid_request_id"
			}
			reqID = val
			haveID = true
		case strings.EqualFold(name, "Content-Length"):
			if haveCL {
				return "", "duplicate_header"
			}
			if !allDigits(val) {
				return "", "invalid_content_length"
			}
			n, err := strconv.Atoi(val)
			if err != nil || n > maxBody {
				return "", "body_too_large"
			}
			declaredCL = n
			haveCL = true
		case strings.EqualFold(name, "Connection"):
			if haveConn {
				return "", "duplicate_header"
			}
			if !strings.EqualFold(val, "close") {
				return "", "bad_connection_header"
			}
			haveConn = true
		default:
			return "", "unknown_header"
		}
	}
	if !haveID {
		return "", "missing_request_id"
	}
	if !haveHost {
		return "", "missing_host"
	}
	if !haveCL {
		return "", "missing_content_length"
	}
	body := buf[headerLen:]
	if declaredCL < 0 || declaredCL != len(body) {
		return "", "content_length_mismatch"
	}
	if declaredCL < 1 || declaredCL > maxBody {
		return "", "invalid_body_length"
	}
	if string(body) != "PQPROBE "+reqID {
		return "", "request_id_body_mismatch"
	}
	return reqID, ""
}

func runClient(rid string, timeout time.Duration) int {
	host := envOr("PQ_HOST", "127.0.0.1")
	port := envOr("PQ_PORT", "19443")
	serverName := envOr("PQ_SERVER_NAME", "localhost")
	caFile := envOr("PQ_CLIENT_CA", "/fixtures/certs/ca.crt")
	groupsSpec := envOr("PQ_CLIENT_GROUPS", "X25519MLKEM768")

	groups, err := parseGroups(groupsSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go client config error: %v\n", err)
		emitError("client", rid, "config", "invalid_group_list")
		return 2
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go client CA read error: %v\n", err)
		emitError("client", rid, "config", "ca_load_failed")
		return 2
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		emitError("client", rid, "config", "ca_load_failed")
		return 2
	}
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		RootCAs:          pool,
		ServerName:       serverName,
		CurvePreferences: groups,
	}
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.Dial("tcp", net.JoinHostPort(host, port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "go client connect error: %v\n", err)
		emitError("client", rid, "tcp_connect", "connect_failed")
		return 3
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	conn := tls.Client(rawConn, cfg)
	if err := conn.Handshake(); err != nil {
		fmt.Fprintf(os.Stderr, "go client handshake failed: %v\n", err)
		emitError("client", rid, "handshake", "handshake_failed")
		return 4
	}
	state := conn.ConnectionState()
	version := versionName(state.Version)
	if state.Version != tls.VersionTLS13 {
		emitError("client", rid, "observe", "unexpected_tls_version")
		return 5
	}
	if state.CurveID == 0 {
		emitError("client", rid, "observe", "group_observation_failed")
		return 5
	}
	group := curveName(state.CurveID)

	body := "PQPROBE " + rid
	req := fmt.Sprintf("POST /probe HTTP/1.1\r\nHost: %s\r\nX-Request-ID: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		serverName, rid, len(body), body)
	if _, err := conn.Write([]byte(req)); err != nil {
		fmt.Fprintf(os.Stderr, "go client write failed: %v\n", err)
		emitError("client", rid, "request", "write_failed")
		return 6
	}
	data, headerLen, err := readHTTP(conn)
	if err != nil {
		emitError("client", rid, "response", "absent_or_malformed_response")
		return 7
	}
	status, respBody, err := parseResponse(data, headerLen)
	if err != nil {
		emitError("client", rid, "response", err.Error())
		return 7
	}
	if status != 200 {
		emitError("client", rid, "response", fmt.Sprintf("http_status_%d", status))
		return 8
	}
	if string(respBody) != body {
		emitError("client", rid, "response", "body_echo_mismatch")
		return 9
	}
	oid, err := newUUID()
	if err != nil {
		emitError("client", rid, "observe", "observation_id_failed")
		return 5
	}
	emitObservation("client", rid, oid, version, group)
	_ = conn.Close()
	return 0
}

func runServer(rid string, timeout time.Duration) int {
	bind := envOr("PQ_BIND", "127.0.0.1")
	port := envOr("PQ_PORT", "19443")
	certFile := envOr("PQ_SERVER_CERT", "/fixtures/certs/server.crt")
	keyFile := envOr("PQ_SERVER_KEY", "/fixtures/certs/server.key")
	groupsSpec := envOr("PQ_SERVER_GROUPS", "X25519MLKEM768")

	groups, err := parseGroups(groupsSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go server config error: %v\n", err)
		emitError("server", rid, "config", "invalid_group_list")
		return 2
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "go server cert error: %v\n", err)
		emitError("server", rid, "config", "cert_load_failed")
		return 2
	}
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		CurvePreferences:       groups,
		SessionTicketsDisabled: true,
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(bind, port))
	if err != nil {
		fmt.Fprintf(os.Stderr, "go server listen error: %v\n", err)
		emitError("server", rid, "listen", "listen_failed")
		return 3
	}
	defer ln.Close()
	if tcpLn, ok := ln.(*net.TCPListener); ok {
		_ = tcpLn.SetDeadline(time.Now().Add(timeout))
	}
	rawConn, err := ln.Accept()
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			emitError("server", rid, "accept", "accept_timeout")
		} else {
			emitError("server", rid, "accept", "accept_failed")
		}
		return 3
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	conn := tls.Server(rawConn, cfg)
	if err := conn.Handshake(); err != nil {
		fmt.Fprintf(os.Stderr, "go server handshake failed: %v\n", err)
		emitError("server", rid, "handshake", "handshake_failed")
		return 4
	}
	state := conn.ConnectionState()
	version := versionName(state.Version)
	if state.Version != tls.VersionTLS13 {
		emitError("server", rid, "observe", "unexpected_tls_version")
		return 5
	}
	if state.CurveID == 0 {
		emitError("server", rid, "observe", "group_observation_failed")
		return 5
	}
	group := curveName(state.CurveID)

	data, headerLen, err := readHTTP(conn)
	if err != nil {
		emitError("server", rid, "request", "absent_or_malformed_request")
		return 6
	}
	reqID, reason := parseRequest(data, headerLen)
	if reason != "" {
		_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		emitError("server", rid, "request", reason)
		return 6
	}
	oid, err := newUUID()
	if err != nil {
		emitError("server", reqID, "observe", "observation_id_failed")
		return 5
	}
	emitObservation("server", reqID, oid, version, group)

	body := string(data[headerLen:])
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
	if _, err := conn.Write([]byte(resp)); err != nil {
		fmt.Fprintf(os.Stderr, "go server write failed: %v\n", err)
		return 7
	}
	_ = conn.Close()
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println(goruntime.Version())
		return
	}
	if len(os.Args) < 2 || (os.Args[1] != "client" && os.Args[1] != "server") {
		fmt.Fprintf(os.Stderr, "usage: %s client|server|--version\n", os.Args[0])
		os.Exit(2)
	}
	role := os.Args[1]
	rid := os.Getenv("PQ_REQUEST_ID")
	if !uuidRE.MatchString(rid) {
		reason := "invalid_request_id"
		if rid == "" {
			reason = "missing_request_id"
		}
		emitError(role, "", "config", reason)
		os.Exit(2)
	}
	timeout := timeoutValue()
	var code int
	if role == "client" {
		code = runClient(rid, timeout)
	} else {
		code = runServer(rid, timeout)
	}
	os.Exit(code)
}
