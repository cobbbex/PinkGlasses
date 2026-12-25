package sshexit

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// testServer is a minimal sshd: public-key auth, "tcpip-forward" (what
// ssh -R asks for) and "exec", which echoes the script it is sent. Enough to
// exercise everything the connector does without a VPS.
type testServer struct {
	addr    string
	hostKey ssh.Signer
	ln      net.Listener
	mu      sync.Mutex
	scripts []string
}

func newTestServer(t *testing.T, authorized ssh.PublicKey) *testServer {
	t.Helper()
	priv, _, err := GenerateKey("host")
	if err != nil {
		t.Fatal(err)
	}
	hk, err := ssh.ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{addr: ln.Addr().String(), hostKey: hk, ln: ln}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if string(k.Marshal()) == string(authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(hk)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, cfg)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *testServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer conn.Close()
	go func() {
		for req := range reqs {
			switch req.Type {
			case "tcpip-forward":
				var p struct {
					Addr string
					Port uint32
				}
				_ = ssh.Unmarshal(req.Payload, &p)
				ln, err := net.Listen("tcp", net.JoinHostPort(p.Addr, strconv.Itoa(int(p.Port))))
				if err != nil {
					req.Reply(false, nil)
					continue
				}
				go func() { <-done(conn); ln.Close() }()
				go s.acceptForwarded(conn, ln, p.Addr, p.Port)
				req.Reply(true, nil)
			case "keepalive@openssh.com":
				req.Reply(true, nil)
			default:
				req.Reply(false, nil)
			}
		}
	}()
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, _ := nc.Accept()
		go func() {
			defer ch.Close()
			for req := range creqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				req.Reply(true, nil)
				script, _ := io.ReadAll(ch)
				s.mu.Lock()
				s.scripts = append(s.scripts, string(script))
				s.mu.Unlock()
				fmt.Fprintf(ch, "ran %d bytes\n", len(script))
				status := make([]byte, 4)
				if strings.Contains(string(script), "exit 7") {
					fmt.Fprintln(ch, "PG-ERR: told to fail")
					binary.BigEndian.PutUint32(status, 7)
				}
				ch.SendRequest("exit-status", false, status)
				return
			}
		}()
	}
}

func done(c *ssh.ServerConn) <-chan struct{} {
	ch := make(chan struct{})
	go func() { c.Wait(); close(ch) }()
	return ch
}

func (s *testServer) acceptForwarded(conn *ssh.ServerConn, ln net.Listener, addr string, port uint32) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			ra := c.RemoteAddr().(*net.TCPAddr)
			payload := ssh.Marshal(struct {
				Addr       string
				Port       uint32
				OriginAddr string
				OriginPort uint32
			}{addr, port, ra.IP.String(), uint32(ra.Port)})
			ch, reqs, err := conn.OpenChannel("forwarded-tcpip", payload)
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			go func() { io.Copy(ch, c); ch.CloseWrite() }()
			io.Copy(c, ch)
		}()
	}
}

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func endpoint(t *testing.T, s *testServer, key []byte) Endpoint {
	host, port, _ := net.SplitHostPort(s.addr)
	p, _ := strconv.Atoi(port)
	return Endpoint{Host: host, Port: p, User: "root", PrivateKey: key}
}

func setup(t *testing.T) (*testServer, []byte) {
	key, _, err := GenerateKey("test")
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := ssh.ParsePrivateKey(key)
	return newTestServer(t, signer.PublicKey()), key
}

// First contact pins the host key; after that only that key is accepted.
func TestDialPinsThenEnforcesHostKey(t *testing.T) {
	s, key := setup(t)
	ep := endpoint(t, s, key)
	var pinned string
	c, err := Dial(context.Background(), ep, func(fp string) error { pinned = fp; return nil })
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if pinned != ssh.FingerprintSHA256(s.hostKey.PublicKey()) {
		t.Fatalf("pinned %q", pinned)
	}

	ep.HostKey = pinned
	c, err = Dial(context.Background(), ep, func(string) error { t.Fatal("pinned again"); return nil })
	if err != nil {
		t.Fatalf("the pinned key was refused: %v", err)
	}
	c.Close()

	ep.HostKey = "SHA256:somebody-else"
	if _, err := Dial(context.Background(), ep, nil); !errors.Is(err, ErrHostKeyChanged) {
		t.Fatalf("a different host key was accepted: %v", err)
	}
}

func TestDialRefusesUnknownClientKey(t *testing.T) {
	s, _ := setup(t)
	other, _, _ := GenerateKey("other")
	if _, err := Dial(context.Background(), endpoint(t, s, other), func(string) error { return nil }); err == nil {
		t.Fatal("a key the server does not know was let in")
	}
}

// What the worker on the VPS sends to its loopback arrives at the gateway
// on this side, and the answer goes back.
func TestForwardCarriesConnectionsBack(t *testing.T) {
	s, key := setup(t)
	gw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	go func() {
		for {
			c, err := gw.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 5)
				io.ReadFull(c, b)
				c.Write([]byte("gateway got " + string(b)))
			}()
		}
	}()

	client, err := Dial(context.Background(), endpoint(t, s, key), func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	port := freePort(t)
	stop, _, err := Forward(client, port, gw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	// "the worker": connect to the VPS's loopback port
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte("hello"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, _ := io.ReadAll(c)
	if string(got) != "gateway got hello" {
		t.Fatalf("got %q", got)
	}
}

func TestRunReturnsOutputAndFailure(t *testing.T) {
	s, key := setup(t)
	client, err := Dial(context.Background(), endpoint(t, s, key), func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	out, err := Run(context.Background(), client, "echo hi\n", 10*time.Second)
	if err != nil || !strings.Contains(out, "ran 8 bytes") {
		t.Fatalf("out %q err %v", out, err)
	}
	out, err = Run(context.Background(), client, "exit 7\n", 10*time.Second)
	if err == nil || FailureReason(out) != "told to fail" {
		t.Fatalf("out %q err %v", out, err)
	}
}

// The script is the one place a value lands in a shell on someone else's
// server: anything not the expected shape is refused before it gets there.
func TestScriptRefusesAnythingShellShaped(t *testing.T) {
	ok := InstallSpec{Image: "ghcr.io/cobbbex/pinkglasses-worker:latest", Token: strings.Repeat("a", 43),
		WorkerName: "vps-1", GatewayPort: 47090, StoreHost: "minio"}
	script, err := Script(ok)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"--network host", "--add-host 'minio:127.0.0.1'",
		"ASM_GATEWAY_URL='http://127.0.0.1:47090'", "--restart unless-stopped"} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	bad := []InstallSpec{
		{Image: "x'; rm -rf /; '", Token: ok.Token, WorkerName: "a", GatewayPort: 47090},
		{Image: ok.Image, Token: "$(id)aaaaaaaaaaaaaaaa", WorkerName: "a", GatewayPort: 47090},
		{Image: ok.Image, Token: ok.Token, WorkerName: "a b", GatewayPort: 47090},
		{Image: ok.Image, Token: ok.Token, WorkerName: "a", GatewayPort: 22},
		{Image: ok.Image, Token: ok.Token, WorkerName: "a", GatewayPort: 47090, StoreHost: "x;y"},
	}
	for i, b := range bad {
		if _, err := Script(b); err == nil {
			t.Errorf("case %d was accepted", i)
		}
	}
}

func TestAuthorizedLineRefusesPassphraseKeys(t *testing.T) {
	priv, line, err := GenerateKey("c")
	if err != nil || !strings.HasPrefix(line, "ssh-ed25519 ") || !strings.HasSuffix(line, " c") {
		t.Fatalf("line %q err %v", line, err)
	}
	if got, _ := AuthorizedLine(priv, "c"); got != line {
		t.Errorf("round trip %q != %q", got, line)
	}
	if _, err := AuthorizedLine([]byte("not a key"), ""); err == nil {
		t.Error("garbage accepted")
	}
}

func TestValidators(t *testing.T) {
	for _, h := range []string{"vps.example.org", "203.0.113.5", "2001:db8::1"} {
		if !ValidHost(h) {
			t.Errorf("%s refused", h)
		}
	}
	for _, h := range []string{"-oProxyCommand=x", "a b", "x;y", ""} {
		if ValidHost(h) {
			t.Errorf("%q accepted", h)
		}
	}
	if !ValidUser("ubuntu") || ValidUser("-x") || ValidUser("root;id") {
		t.Error("user validation")
	}
}

// Removing an exit takes its own key out of authorized_keys, matched on the
// key's body; anything that is not a key body is never put into the script.
func TestUninstallRemovesTheExitsKey(t *testing.T) {
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILksWVGexb4rTUBoefcRgTXPol5qqd0VTRcIjYNxUGNI pinkglasses-vps-173"
	s := UninstallScript(key)
	if !strings.Contains(s, "grep -vF 'AAAAC3NzaC1lZDI1NTE5AAAAILksWVGexb4rTUBoefcRgTXPol5qqd0VTRcIjYNxUGNI' ~/.ssh/authorized_keys") {
		t.Errorf("key not removed:\n%s", s)
	}
	if !strings.Contains(s, "docker rm -f "+containerName) {
		t.Error("worker not removed")
	}
	for _, bad := range []string{"", "ssh-ed25519", "ssh-ed25519 AAAA'; rm -rf / #"} {
		if strings.Contains(UninstallScript(bad), "authorized_keys") {
			t.Errorf("%q reached the script", bad)
		}
	}
}

// A late answer does not end the session; only `misses` intervals in a row
// with no answer do, and a failed ping ends it at once.
func TestKeepAliveToleratesLateReplies(t *testing.T) {
	run := func(ping func() error, wait time.Duration) bool {
		closed := make(chan struct{}, 1)
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		go keepAlive(ctx, ping, func() error { closed <- struct{}{}; return nil }, 20*time.Millisecond, 3)
		select {
		case <-closed:
			return true
		case <-ctx.Done():
			return false
		}
	}
	slow := func() error { time.Sleep(30 * time.Millisecond); return nil } // late by half an interval
	if run(slow, 400*time.Millisecond) {
		t.Error("closed a session whose pings were only late")
	}
	dead := func() error { time.Sleep(time.Hour); return nil }
	if !run(dead, 400*time.Millisecond) {
		t.Error("kept a session whose pings never came back")
	}
	gone := func() error { return io.EOF }
	if !run(gone, 100*time.Millisecond) {
		t.Error("kept a session whose ping failed")
	}
}

// A VPS that accepts the connection and never speaks SSH is given up on,
// not waited for.
func TestDialGivesUpOnASilentServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // accept, then say nothing
		}
	}()
	key, _, err := GenerateKey("test")
	if err != nil {
		t.Fatal(err)
	}
	old := handshakeTimeout
	handshakeTimeout = 300 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	host, port, _ := net.SplitHostPort(ln.Addr().String())
	p, _ := strconv.Atoi(port)
	done := make(chan error, 1)
	go func() {
		_, err := Dial(context.Background(), Endpoint{Host: host, Port: p, User: "root", PrivateKey: key, HostKey: "SHA256:x"}, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "did not answer") {
			t.Errorf("err %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Dial waited past the handshake deadline")
	}
}

// A reinstall must not cost the VPS its downloaded wordlists: they live
// outside the container, are carried over from one that kept them inside
// before it is removed, and go only with an uninstall.
func TestWordlistCacheOutlivesReinstall(t *testing.T) {
	script, err := Script(InstallSpec{Image: "ghcr.io/x/y:latest", Token: "abcdefghijklmnopqrstuvwxyz0123456789", WorkerName: "vps-1", GatewayPort: 47090})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "-v "+cacheDir+":/var/cache/asm/wordlists") {
		t.Error("the worker does not mount the cache kept on the VPS")
	}
	save, rm := strings.Index(script, "docker cp "), strings.Index(script, "docker rm -f")
	if save < 0 || rm < save {
		t.Errorf("lists inside the old container are not saved before it is removed (cp at %d, rm at %d)", save, rm)
	}
	if strings.Contains(script, "rm -rf") {
		t.Error("the install script deletes a directory")
	}
	if !strings.Contains(UninstallScript(""), cacheDir) {
		t.Error("an uninstall leaves the cache behind")
	}
}
