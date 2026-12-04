// Package mqttproxy is the MQTT proxy between the Android agents and the broker of Headwind MDM (README.md#per-device-
// secrets). The agents connect here (the TLS of the proxy of MCloud in front); the proxy authenticates each agent
// itself and connects to the broker for it with the credentials of the agents of Headwind MDM, which no device needs:
//   - an agent with its own secret: the user mcloud, its device ID as the client ID and the password of its secret;
//     every push the broker sends it is signed with its secret and numbered (agentauth.PushSignature);
//   - an agent with the shared secret (the user hmdm of Headwind MDM) while MDM_ANDROID_SHARED_SECRET_ALLOWED is true,
//     unless its device used its own secret before: the pushes are passed as they are.
//
// Either agent may subscribe to the topic of its own device ID only (the broker lets the user hmdm read every
// topic) and publishes nothing; a will message is refused.
package mqttproxy

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/zebrunner/mcloud-mdm/internal/agentauth"
)

// The types of the MQTT control packets (MQTT 3.1 and 3.1.1).
const (
	typeConnect     = 1
	typeConnack     = 2
	typePublish     = 3
	typePuback      = 4
	typePubrec      = 5
	typePubrel      = 6
	typePubcomp     = 7
	typeSubscribe   = 8
	typeUnsubscribe = 10
	typePingreq     = 12
	typeDisconnect  = 14
)

// The return codes of CONNACK.
const (
	connackProtocol     = 1
	connackIdentifier   = 2
	connackUnavailable  = 3
	connackNotAuthorize = 5
)

// The limits of the packets: an agent sends small ones only, the broker the push messages.
const (
	maxClientPacket = 64 << 10
	maxBrokerPacket = 8 << 20
	connectTimeout  = 30 * time.Second
)

var serialPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{4,64}$`)

// Proxy accepts the agents on Listen and connects them to Broker (the MQTT broker of Headwind MDM, host:port).
type Proxy struct {
	Broker   string
	Keys     *agentauth.Keys
	Registry *agentauth.Registry
	Sequence *agentauth.Sequence
	Known    interface {
		Known(serial string) (bool, error)
	}
	Log *slog.Logger

	mu    sync.Mutex
	conns map[string]map[net.Conn]bool
}

// Serve accepts the connections of the listener until it is closed.
func (p *Proxy) Serve(l net.Listener) error {
	p.Registry.OnForget(p.Drop)
	for {
		conn, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return err
		}
		go p.handle(conn)
	}
}

// Drop closes the connections of the device (it left the server).
func (p *Proxy) Drop(serial string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for c := range p.conns[serial] {
		_ = c.Close()
	}
}

func (p *Proxy) track(serial string, c net.Conn, on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conns == nil {
		p.conns = map[string]map[net.Conn]bool{}
	}
	if on {
		if p.conns[serial] == nil {
			p.conns[serial] = map[net.Conn]bool{}
		}
		p.conns[serial][c] = true
		return
	}
	delete(p.conns[serial], c)
	if len(p.conns[serial]) == 0 {
		delete(p.conns, serial)
	}
}

// packet is an MQTT control packet: the first byte of its fixed header and its variable header with its payload
type packet struct {
	header byte
	body   []byte
}

func (p packet) kind() byte { return p.header >> 4 }

func readPacket(r *bufio.Reader, limit int) (packet, error) {
	header, err := r.ReadByte()
	if err != nil {
		return packet{}, err
	}
	length, multiplier := 0, 1
	for i := 0; ; i++ {
		if i == 4 {
			return packet{}, errors.New("a malformed remaining length")
		}
		b, err := r.ReadByte()
		if err != nil {
			return packet{}, err
		}
		length += int(b&0x7f) * multiplier
		if b&0x80 == 0 {
			break
		}
		multiplier *= 128
	}
	if length > limit {
		return packet{}, fmt.Errorf("a packet of %d bytes, %d at most", length, limit)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return packet{}, err
	}
	return packet{header: header, body: body}, nil
}

func (p packet) bytes() []byte {
	out := []byte{p.header}
	n := len(p.body)
	for {
		b := byte(n % 128)
		n /= 128
		if n > 0 {
			b |= 0x80
		}
		out = append(out, b)
		if n == 0 {
			break
		}
	}
	return append(out, p.body...)
}

// reader reads the fields of a packet body
type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if len(r.b) < n {
		r.err = errors.New("a truncated packet")
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u8() byte {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) u16() int {
	if v := r.take(2); v != nil {
		return int(binary.BigEndian.Uint16(v))
	}
	return 0
}

func (r *reader) bin() []byte { return r.take(r.u16()) }

func (r *reader) str() string { return string(r.bin()) }

func appendBin(out, v []byte) []byte {
	out = binary.BigEndian.AppendUint16(out, uint16(len(v)))
	return append(out, v...)
}

// connect is the CONNECT of an agent
type connect struct {
	protocol  string
	level     byte
	clean     bool
	keepAlive int
	clientID  string
	will      bool
	username  string
	password  string
	hasUser   bool
	hasPass   bool
}

func parseConnect(body []byte) (*connect, error) {
	r := &reader{b: body}
	c := &connect{protocol: r.str(), level: r.u8()}
	flags := r.u8()
	c.keepAlive = r.u16()
	c.clientID = r.str()
	c.clean = flags&0x02 != 0
	c.will = flags&0x04 != 0
	if c.will {
		r.str()
		r.bin()
	}
	c.hasUser, c.hasPass = flags&0x80 != 0, flags&0x40 != 0
	if c.hasUser {
		c.username = r.str()
	}
	if c.hasPass {
		c.password = string(r.bin())
	}
	if r.err != nil {
		return nil, r.err
	}
	return c, nil
}

// upstream is the CONNECT of the proxy to the broker for the agent: its protocol, its session and its client ID with
// the credentials of the agents of Headwind MDM, no will
func (c *connect) upstream(password string) packet {
	body := appendBin(nil, []byte(c.protocol))
	flags := byte(0xc0)
	if c.clean {
		flags |= 0x02
	}
	body = append(body, c.level, flags)
	body = binary.BigEndian.AppendUint16(body, uint16(c.keepAlive))
	body = appendBin(body, []byte(c.clientID))
	body = appendBin(body, []byte(agentauth.LegacyMQTTUser))
	body = appendBin(body, []byte(password))
	return packet{header: typeConnect << 4, body: body}
}

func connack(code byte) packet {
	return packet{header: typeConnack << 4, body: []byte{0, code}}
}

// session is a connection of an agent
type session struct {
	device string
	mode   agentauth.Mode
	secret string
}

func (p *Proxy) handle(client net.Conn) {
	defer client.Close()
	remote := client.RemoteAddr().String()
	in := bufio.NewReader(client)
	_ = client.SetReadDeadline(time.Now().Add(connectTimeout))
	first, err := readPacket(in, maxClientPacket)
	if err != nil {
		p.Log.Debug("mqtt: no CONNECT", "remote", remote, "err", err)
		return
	}
	if first.kind() != typeConnect {
		p.Log.Warn("mqtt: refused, the first packet is not a CONNECT", "remote", remote)
		return
	}
	c, err := parseConnect(first.body)
	if err != nil {
		p.Log.Warn("mqtt: refused, a malformed CONNECT", "remote", remote, "err", err)
		return
	}
	if !(c.protocol == "MQTT" && c.level == 4) && !(c.protocol == "MQIsdp" && c.level == 3) {
		_, _ = client.Write(connack(connackProtocol).bytes())
		return
	}
	s, code, reason := p.authenticate(c)
	if s == nil {
		p.Log.Warn("mqtt: agent refused: "+reason, "client", c.clientID, "user", c.username, "remote", remote)
		_, _ = client.Write(connack(code).bytes())
		return
	}
	broker, err := net.DialTimeout("tcp", p.Broker, connectTimeout)
	if err != nil {
		p.Log.Error("mqtt: the broker of Headwind MDM does not answer", "broker", p.Broker, "err", err)
		_, _ = client.Write(connack(connackUnavailable).bytes())
		return
	}
	defer broker.Close()
	out := bufio.NewReader(broker)
	_ = broker.SetDeadline(time.Now().Add(connectTimeout))
	if _, err := broker.Write(c.upstream(agentauth.LegacyMQTTPassword(p.Keys.Shared)).bytes()); err != nil {
		p.Log.Error("mqtt: the CONNECT to the broker failed", "err", err)
		return
	}
	ack, err := readPacket(out, maxClientPacket)
	if err != nil || ack.kind() != typeConnack || len(ack.body) != 2 {
		p.Log.Error("mqtt: no CONNACK of the broker", "err", err)
		_, _ = client.Write(connack(connackUnavailable).bytes())
		return
	}
	if _, err := client.Write(ack.bytes()); err != nil || ack.body[1] != 0 {
		if ack.body[1] != 0 {
			p.Log.Error("mqtt: the broker of Headwind MDM refused the proxy: HMDM_SHARED_SECRET differs from its SHARED_SECRET?",
				"code", ack.body[1], "client", c.clientID)
		}
		return
	}
	_ = broker.SetDeadline(time.Time{})
	if err := p.Registry.Seen(s.device, s.mode, "mqtt"); err != nil {
		p.Log.Error("the registry of the agents not saved", "err", err)
	}
	p.track(s.device, client, true)
	defer p.track(s.device, client, false)
	p.Log.Info("mqtt: agent connected", "device", s.device, "mode", s.mode, "remote", remote)

	// the keepalive of the agent bounds the silence of its connection (1.5 times, as the broker does)
	idle := time.Duration(0)
	if c.keepAlive > 0 {
		idle = time.Duration(c.keepAlive)*1500*time.Millisecond + 30*time.Second
	}
	done := make(chan string, 2)
	go func() { done <- p.fromClient(s, client, in, broker, idle) }()
	go func() { done <- p.fromBroker(s, broker, out, client) }()
	reason = <-done
	p.Log.Info("mqtt: agent disconnected", "device", s.device, "reason", reason)
}

// authenticate checks the CONNECT of an agent: its session, or the CONNACK code and the reason of the refusal
func (p *Proxy) authenticate(c *connect) (*session, byte, string) {
	if c.will {
		return nil, connackNotAuthorize, "a will message"
	}
	if !serialPattern.MatchString(c.clientID) {
		return nil, connackIdentifier, "the client ID is not a device ID"
	}
	switch c.username {
	case agentauth.MQTTUser:
		if !p.Keys.Enabled() {
			return nil, connackNotAuthorize, "a device secret, MDM_ANDROID_DEVICE_KEY is not set"
		}
		for _, cred := range p.Keys.Secrets(c.clientID) {
			if agentauth.Equal(c.password, agentauth.MQTTPassword(cred.Secret, c.clientID)) {
				known, err := p.Known.Known(c.clientID)
				if err != nil {
					return nil, connackUnavailable, "the devices of Headwind MDM are not read: " + err.Error()
				}
				if !known {
					return nil, connackNotAuthorize, "not a device of the server"
				}
				return &session{device: c.clientID, mode: cred.Mode, secret: cred.Secret}, 0, ""
			}
		}
		return nil, connackNotAuthorize, "a wrong password"
	case agentauth.LegacyMQTTUser:
		if !p.Keys.SharedAllowed {
			return nil, connackNotAuthorize, "the shared secret, MDM_ANDROID_SHARED_SECRET_ALLOWED=false"
		}
		if !agentauth.Equal(c.password, agentauth.LegacyMQTTPassword(p.Keys.Shared)) {
			return nil, connackNotAuthorize, "a wrong password"
		}
		if p.Registry.Migrated(c.clientID) {
			return nil, connackNotAuthorize, "the shared secret for a device that has its own secret"
		}
		return &session{device: c.clientID, mode: agentauth.ModeShared}, 0, ""
	}
	return nil, connackNotAuthorize, "an unknown user"
}

// fromClient passes the packets of the agent: its subscription to its own topic, the acknowledgements, the pings
func (p *Proxy) fromClient(s *session, client net.Conn, in *bufio.Reader, broker net.Conn, idle time.Duration) string {
	defer broker.Close()
	for {
		if idle > 0 {
			_ = client.SetReadDeadline(time.Now().Add(idle))
		}
		pk, err := readPacket(in, maxClientPacket)
		if err != nil {
			return "agent: " + err.Error()
		}
		switch pk.kind() {
		case typeSubscribe:
			if topic, ok := ownTopics(pk.body, s.device); !ok {
				p.Log.Warn("mqtt: agent closed: a subscription to another topic", "device", s.device, "topic", topic)
				return "a subscription to another topic"
			}
		case typeUnsubscribe, typePuback, typePubrec, typePubrel, typePubcomp, typePingreq:
		case typeDisconnect:
			_, _ = broker.Write(pk.bytes())
			return "DISCONNECT"
		default:
			p.Log.Warn("mqtt: agent closed: a packet an agent does not send", "device", s.device, "type", pk.kind())
			return fmt.Sprintf("a packet of type %d", pk.kind())
		}
		if _, err := broker.Write(pk.bytes()); err != nil {
			return "broker: " + err.Error()
		}
	}
}

// ownTopics checks that a SUBSCRIBE asks for the topic of the device only; the first other topic otherwise
func ownTopics(body []byte, device string) (string, bool) {
	r := &reader{b: body}
	r.u16()
	n := 0
	for len(r.b) > 0 && r.err == nil {
		topic := r.str()
		r.u8()
		if r.err == nil && topic != device {
			return topic, false
		}
		n++
	}
	return "", r.err == nil && n > 0
}

// fromBroker passes the packets of the broker; a push of an agent with its own secret is signed
func (p *Proxy) fromBroker(s *session, broker net.Conn, out *bufio.Reader, client net.Conn) string {
	defer client.Close()
	for {
		pk, err := readPacket(out, maxBrokerPacket)
		if err != nil {
			return "broker: " + err.Error()
		}
		if pk.kind() == typePublish {
			signed, err := p.publish(s, pk)
			if err != nil {
				p.Log.Error("mqtt: a push not passed", "device", s.device, "err", err)
				return "a push not passed: " + err.Error()
			}
			pk = signed
		}
		if _, err := client.Write(pk.bytes()); err != nil {
			return "agent: " + err.Error()
		}
	}
}

// Envelope is a signed push: the message of Headwind MDM as it is (Msg), its number and its signature.
type Envelope struct {
	MCloud int    `json:"mcloud"`
	Seq    int64  `json:"seq"`
	Msg    string `json:"msg"`
	Sig    string `json:"sig"`
}

// publish checks the topic of a PUBLISH of the broker and signs its message for an agent with its own secret
func (p *Proxy) publish(s *session, pk packet) (packet, error) {
	r := &reader{b: pk.body}
	topic := r.str()
	var id []byte
	if pk.header&0x06 != 0 {
		id = r.take(2)
	}
	if r.err != nil {
		return pk, r.err
	}
	if topic != s.device {
		return pk, fmt.Errorf("a push of the topic %q", topic)
	}
	if s.secret == "" {
		return pk, nil
	}
	seq, err := p.Sequence.Next()
	if err != nil {
		return pk, err
	}
	msg := strings.ToValidUTF8(string(r.b), "\uFFFD")
	env, err := json.Marshal(Envelope{MCloud: 1, Seq: seq, Msg: msg, Sig: agentauth.PushSignature(s.secret, s.device, seq, msg)})
	if err != nil {
		return pk, err
	}
	body := appendBin(nil, []byte(topic))
	body = append(body, id...)
	return packet{header: pk.header, body: append(body, env...)}, nil
}
