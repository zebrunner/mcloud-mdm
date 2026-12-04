package mqttproxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/zebrunner/mcloud-mdm/internal/agentauth"
)

const (
	testKey    = "0123456789abcdef0123456789abcdef"
	testShared = "shared-secret-0123"
)

type known map[string]bool

func (k known) Known(serial string) (bool, error) { return k[serial], nil }

// broker is a fake broker of Headwind MDM: it accepts the connections of the proxy and hands them to the test
type broker struct {
	l     net.Listener
	conns chan net.Conn
}

func newBroker(t *testing.T) *broker {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &broker{l: l, conns: make(chan net.Conn, 4)}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			b.conns <- c
		}
	}()
	t.Cleanup(func() { l.Close() })
	return b
}

func (b *broker) accept(t *testing.T) (net.Conn, *bufio.Reader) {
	t.Helper()
	select {
	case c := <-b.conns:
		t.Cleanup(func() { c.Close() })
		return c, bufio.NewReader(c)
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy did not connect to the broker")
	}
	return nil, nil
}

func start(t *testing.T) (*Proxy, *broker, string) {
	t.Helper()
	b := newBroker(t)
	reg, err := agentauth.OpenRegistry(filepath.Join(t.TempDir(), "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	seq, _ := agentauth.OpenSequence(filepath.Join(t.TempDir(), "seq"))
	p := &Proxy{Broker: b.l.Addr().String(), Keys: &agentauth.Keys{Device: testKey, Shared: testShared, SharedAllowed: true},
		Registry: reg, Sequence: seq, Known: known{"SER001": true, "SER002": true}, Log: slog.New(slog.DiscardHandler)}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = p.Serve(l) }()
	t.Cleanup(func() { l.Close() })
	return p, b, l.Addr().String()
}

func connectPacket(protocol string, level byte, clientID, user, password string, will bool) []byte {
	body := appendBin(nil, []byte(protocol))
	flags := byte(0x02)
	if user != "" {
		flags |= 0x80
	}
	if password != "" {
		flags |= 0x40
	}
	if will {
		flags |= 0x04
	}
	body = append(body, level, flags, 0, 60)
	body = appendBin(body, []byte(clientID))
	if will {
		body = appendBin(body, []byte("t"))
		body = appendBin(body, []byte("m"))
	}
	if user != "" {
		body = appendBin(body, []byte(user))
	}
	if password != "" {
		body = appendBin(body, []byte(password))
	}
	return packet{header: typeConnect << 4, body: body}.bytes()
}

func dial(t *testing.T, addr string, connect []byte) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(connect); err != nil {
		t.Fatal(err)
	}
	return c, bufio.NewReader(c)
}

func read(t *testing.T, r *bufio.Reader) packet {
	t.Helper()
	p, err := readPacket(r, maxBrokerPacket)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func devicePassword(device string) string {
	return agentauth.MQTTPassword((&agentauth.Keys{Device: testKey}).Secret(device), device)
}

func subscribe(topic string) []byte {
	body := binary.BigEndian.AppendUint16(nil, 1)
	body = appendBin(body, []byte(topic))
	return packet{header: typeSubscribe<<4 | 0x02, body: append(body, 2)}.bytes()
}

func publish(topic string, id uint16, payload string) []byte {
	body := appendBin(nil, []byte(topic))
	body = binary.BigEndian.AppendUint16(body, id)
	return packet{header: typePublish<<4 | 0x04, body: append(body, payload...)}.bytes()
}

// accepted connects the agent and lets the broker accept it; the CONNECT the broker got is returned
func accepted(t *testing.T, b *broker, addr string, connect []byte) (net.Conn, *bufio.Reader, net.Conn, *bufio.Reader, *connect) {
	t.Helper()
	agent, ar := dial(t, addr, connect)
	bc, br := b.accept(t)
	_ = bc.SetDeadline(time.Now().Add(5 * time.Second))
	up := read(t, br)
	c, err := parseConnect(up.body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bc.Write(connack(0).bytes()); err != nil {
		t.Fatal(err)
	}
	if ack := read(t, ar); ack.kind() != typeConnack || ack.body[1] != 0 {
		t.Fatalf("CONNACK %v", ack)
	}
	return agent, ar, bc, br, c
}

func TestDeviceAgent(t *testing.T) {
	p, b, addr := start(t)
	agent, ar, bc, br, up := accepted(t, b, addr, connectPacket("MQTT", 4, "SER001", agentauth.MQTTUser, devicePassword("SER001"), false))
	// the broker gets the credentials of the agents of Headwind MDM for the client ID of the device
	if up.clientID != "SER001" || up.username != agentauth.LegacyMQTTUser || up.password != agentauth.LegacyMQTTPassword(testShared) ||
		up.protocol != "MQTT" || up.level != 4 || !up.clean || up.will {
		t.Errorf("upstream CONNECT %+v", up)
	}
	if _, err := agent.Write(subscribe("SER001")); err != nil {
		t.Fatal(err)
	}
	if sub := read(t, br); sub.kind() != typeSubscribe {
		t.Errorf("subscription %v", sub)
	}
	// a push of the broker reaches the agent signed and numbered
	msg := `{messageType: "mcloudRelease"}`
	for i := 0; i < 2; i++ {
		if _, err := bc.Write(publish("SER001", 7, msg)); err != nil {
			t.Fatal(err)
		}
	}
	var last int64
	for i := 0; i < 2; i++ {
		pub := read(t, ar)
		r := &reader{b: pub.body}
		if pub.kind() != typePublish || r.str() != "SER001" || r.u16() != 7 || pub.header&0x06 != 0x04 {
			t.Fatalf("push %v", pub)
		}
		var env Envelope
		if err := json.Unmarshal(r.b, &env); err != nil {
			t.Fatal(err)
		}
		secret := p.Keys.Secret("SER001")
		if env.MCloud != 1 || env.Msg != msg || env.Seq <= last || env.Sig != agentauth.PushSignature(secret, "SER001", env.Seq, msg) {
			t.Errorf("envelope %+v", env)
		}
		last = env.Seq
	}
	// the acknowledgements and the pings pass
	for _, pk := range []packet{{header: typePubrec << 4, body: []byte{0, 7}}, {header: typePingreq << 4}} {
		if _, err := agent.Write(pk.bytes()); err != nil {
			t.Fatal(err)
		}
		if got := read(t, br); got.header != pk.header {
			t.Errorf("passed %v", got)
		}
	}
	if s, _ := p.Registry.Get("SER001"); s.Mode != agentauth.ModeDevice || s.Via != "mqtt" {
		t.Errorf("registry %+v", s)
	}
	// a subscription to another topic closes the connection
	if _, err := agent.Write(subscribe("#")); err != nil {
		t.Fatal(err)
	}
	if _, err := readPacket(ar, maxBrokerPacket); err == nil {
		t.Error("the connection stays after a subscription to #")
	}
}

func TestPublishOfAgentCloses(t *testing.T) {
	_, b, addr := start(t)
	agent, ar, _, br, _ := accepted(t, b, addr, connectPacket("MQIsdp", 3, "SER001", agentauth.MQTTUser, devicePassword("SER001"), false))
	if _, err := agent.Write(publish("SER002", 1, "{}")); err != nil {
		t.Fatal(err)
	}
	if _, err := readPacket(ar, maxBrokerPacket); err == nil {
		t.Error("a PUBLISH of the agent")
	}
	if _, err := readPacket(br, maxBrokerPacket); err == nil {
		t.Error("the PUBLISH reached the broker")
	}
}

func TestRefusals(t *testing.T) {
	p, b, addr := start(t)
	cases := []struct {
		name    string
		connect []byte
		code    byte
	}{
		{"a wrong password", connectPacket("MQTT", 4, "SER001", agentauth.MQTTUser, devicePassword("SER002"), false), connackNotAuthorize},
		{"not a device of the server", connectPacket("MQTT", 4, "SER009", agentauth.MQTTUser, devicePassword("SER009"), false), connackNotAuthorize},
		{"a will", connectPacket("MQTT", 4, "SER001", agentauth.MQTTUser, devicePassword("SER001"), true), connackNotAuthorize},
		{"a wildcard client", connectPacket("MQTT", 4, "#", agentauth.MQTTUser, "x", false), connackIdentifier},
		{"the admin of the broker", connectPacket("MQTT", 4, "SER001", "admin", "x", false), connackNotAuthorize},
		{"no user", connectPacket("MQTT", 4, "SER001", "", "", false), connackNotAuthorize},
		{"another protocol", connectPacket("MQTT", 5, "SER001", agentauth.MQTTUser, devicePassword("SER001"), false), connackProtocol},
	}
	for _, c := range cases {
		_, r := dial(t, addr, c.connect)
		if ack := read(t, r); ack.kind() != typeConnack || ack.body[1] != c.code {
			t.Errorf("%s: %v", c.name, ack)
		}
	}
	// the shared secret: passed while allowed and the device never used its own secret
	legacy := connectPacket("MQTT", 4, "SER002", agentauth.LegacyMQTTUser, agentauth.LegacyMQTTPassword(testShared), false)
	_, ar, bc, _, _ := accepted(t, b, addr, legacy)
	if _, err := bc.Write(publish("SER002", 3, `{messageType: "configUpdated"}`)); err != nil {
		t.Fatal(err)
	}
	pub := read(t, ar)
	r := &reader{b: pub.body}
	if r.str(); r.u16() != 3 || string(r.b) != `{messageType: "configUpdated"}` {
		t.Errorf("a push of a legacy agent is passed as it is: %q", r.b)
	}
	if err := p.Registry.Seen("SER002", agentauth.ModeDevice, "http"); err != nil {
		t.Fatal(err)
	}
	_, r2 := dial(t, addr, legacy)
	if ack := read(t, r2); ack.body[1] != connackNotAuthorize {
		t.Errorf("downgrade: %v", ack)
	}
	p.Keys.SharedAllowed = false
	_, r3 := dial(t, addr, connectPacket("MQTT", 4, "SER001", agentauth.LegacyMQTTUser, agentauth.LegacyMQTTPassword(testShared), false))
	if ack := read(t, r3); ack.body[1] != connackNotAuthorize {
		t.Errorf("shared secret off: %v", ack)
	}
	if len(b.conns) != 0 {
		t.Errorf("%d refused agents reached the broker", len(b.conns))
	}
}

func TestForgetDrops(t *testing.T) {
	p, b, addr := start(t)
	_, ar, _, _, _ := accepted(t, b, addr, connectPacket("MQTT", 4, "SER001", agentauth.MQTTUser, devicePassword("SER001"), false))
	if err := p.Registry.Forget("SER001"); err != nil {
		t.Fatal(err)
	}
	if _, err := readPacket(ar, maxBrokerPacket); err == nil {
		t.Error("the connection of a forgotten device stays")
	}
}

func TestBrokerRefusal(t *testing.T) {
	_, b, addr := start(t)
	_, ar := dial(t, addr, connectPacket("MQTT", 4, "SER001", agentauth.MQTTUser, devicePassword("SER001"), false))
	bc, br := b.accept(t)
	read(t, br)
	if _, err := bc.Write(connack(connackNotAuthorize).bytes()); err != nil {
		t.Fatal(err)
	}
	if ack := read(t, ar); ack.body[1] != connackNotAuthorize {
		t.Errorf("the refusal of the broker is passed: %v", ack)
	}
	if _, err := readPacket(ar, maxBrokerPacket); err == nil {
		t.Error("the connection stays")
	}
}

func TestPacketCodec(t *testing.T) {
	for _, n := range []int{0, 127, 128, 16383, 16384, 300000} {
		p := packet{header: 0x30, body: make([]byte, n)}
		got, err := readPacket(bufio.NewReader(bytesReader(p.bytes())), 1<<20)
		if err != nil || len(got.body) != n || got.header != 0x30 {
			t.Errorf("%d: %v", n, err)
		}
	}
	if _, err := readPacket(bufio.NewReader(bytesReader([]byte{0x30, 0xff, 0xff, 0xff, 0xff, 0x01})), 1<<20); err == nil {
		t.Error("a malformed length")
	}
	if _, err := readPacket(bufio.NewReader(bytesReader(packet{header: 0x30, body: make([]byte, 100)}.bytes())), 10); err == nil {
		t.Error("a packet over the limit")
	}
	if _, ok := ownTopics(binary.BigEndian.AppendUint16(nil, 1), "SER001"); ok {
		t.Error("a SUBSCRIBE without a topic")
	}
}

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }
