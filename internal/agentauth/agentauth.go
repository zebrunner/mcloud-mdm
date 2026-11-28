// Package agentauth holds the credentials of the Android agents (README.md#per-device-secrets): every agent gets its
// own secret, derived from MDM_ANDROID_DEVICE_KEY and its serial, instead of the shared secret of Headwind MDM. The
// agent signs its requests and authenticates to MQTT with it; mcloud-mdm checks them (the gateway, the MQTT proxy)
// and talks to Headwind MDM with the shared secret, which no device needs then. The pushes to an agent are signed
// with its secret too.
//
// Every value is an HMAC-SHA256 with its own context string: a value of one use is never valid for another one.
package agentauth

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strconv"
	"strings"
)

// The context strings of the HMACs; the agent (android/agent) uses the same ones.
const (
	contextSecret  = "mcloud-mdm/android/device-secret/v1\n"
	contextRequest = "mcloud-mdm/android/request/v1\n"
	contextMQTT    = "mcloud-mdm/android/mqtt/v1\n"
	contextConfig  = "mcloud-mdm/android/config/v1\n"
	contextPush    = "mcloud-mdm/android/push/v1\n"
)

// The headers of a request of an agent with its own secret.
const (
	HeaderDevice    = "X-MCloud-Device"
	HeaderSignature = "X-MCloud-Signature"
	// SignaturePrefix is the version of the signature in HeaderSignature
	SignaturePrefix = "v1="
)

// MQTTUser is the MQTT user name of an agent with its own secret; the agents with the shared secret are LegacyMQTTUser.
const (
	MQTTUser       = "mcloud"
	LegacyMQTTUser = "hmdm"
)

// Mode is how an agent authenticates.
type Mode string

// The modes of the agents.
const (
	// ModeDevice: the secret of the device (MDM_ANDROID_DEVICE_KEY)
	ModeDevice Mode = "device"
	// ModePrevious: the secret of the device derived from MDM_ANDROID_DEVICE_KEY_PREVIOUS (a key rotation)
	ModePrevious Mode = "device-previous"
	// ModeShared: the shared secret of Headwind MDM (an agent before 6.40.2-mcloud, or not set up again yet)
	ModeShared Mode = "shared"
)

// Keys are the keys of the agents: the key of the device secrets (and the previous one of a rotation) and the shared
// secret of Headwind MDM.
type Keys struct {
	// Device is MDM_ANDROID_DEVICE_KEY; empty: no device secrets (every agent uses the shared secret)
	Device string
	// Previous is MDM_ANDROID_DEVICE_KEY_PREVIOUS: the secrets of the agents not set up again since a rotation
	Previous string
	// Shared is HMDM_SHARED_SECRET, the SHARED_SECRET of Headwind MDM
	Shared string
	// SharedAllowed: the agents may still authenticate with the shared secret (MDM_ANDROID_SHARED_SECRET_ALLOWED)
	SharedAllowed bool
}

// Enabled reports device secrets.
func (k *Keys) Enabled() bool {
	return k != nil && k.Device != ""
}

func mac(key, message string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(message))
	return hex.EncodeToString(h.Sum(nil))
}

// derive is the device secret of the serial under the key: 64 hex characters.
func derive(key, serial string) string {
	return mac(key, contextSecret+serial)
}

// Secret is the secret of the device under MDM_ANDROID_DEVICE_KEY, empty without the key.
func (k *Keys) Secret(serial string) string {
	if !k.Enabled() {
		return ""
	}
	return derive(k.Device, serial)
}

// PreviousSecret is the secret of the device under MDM_ANDROID_DEVICE_KEY_PREVIOUS, empty without it.
func (k *Keys) PreviousSecret(serial string) string {
	if !k.Enabled() || k.Previous == "" {
		return ""
	}
	return derive(k.Previous, serial)
}

// Credential is a secret of a device and its mode.
type Credential struct {
	Mode   Mode
	Secret string
}

// Secrets are the secrets the device may have with their modes: the current one first.
func (k *Keys) Secrets(serial string) []Credential {
	var out []Credential
	if s := k.Secret(serial); s != "" {
		out = append(out, Credential{Mode: ModeDevice, Secret: s})
	}
	if s := k.PreviousSecret(serial); s != "" {
		out = append(out, Credential{Mode: ModePrevious, Secret: s})
	}
	return out
}

// BodyHash is the hex SHA-256 of a request body (of nothing for none).
func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// RequestSignature signs a request of the agent: its method, its URI as sent (path and query) and its body.
func RequestSignature(secret, device, method, uri, bodyHash string) string {
	return mac(secret, contextRequest+device+"\n"+strings.ToUpper(method)+"\n"+uri+"\n"+bodyHash)
}

// MQTTPassword is the MQTT password of the agent of the device.
func MQTTPassword(secret, device string) string {
	return mac(secret, contextMQTT+device)
}

// ConfigSignature signs the configuration of the device (ConfigData of the answer of Headwind MDM).
func ConfigSignature(secret, device, data string) string {
	return mac(secret, contextConfig+device+"\n"+data)
}

// PushSignature signs a push message of the device: its sequence number and the message as the agent gets it.
func PushSignature(secret, device string, seq int64, message string) string {
	return mac(secret, contextPush+device+"\n"+strconv.FormatInt(seq, 10)+"\n"+message)
}

// Equal compares two hex values in constant time (any case); an empty one is never equal.
func Equal(a, b string) bool {
	return a != "" && b != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(a)), []byte(strings.ToLower(b))) == 1
}

// LegacySignature is a signature of Headwind MDM: the upper case hex SHA-1 of the shared secret and the value.
func LegacySignature(value string) string {
	sum := sha1.Sum([]byte(value))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// LegacyMQTTPassword is the MQTT password of the user hmdm of Headwind MDM (the agents with the shared secret).
func LegacyMQTTPassword(shared string) string {
	return LegacySignature(LegacyMQTTUser + shared)
}

// ConfigData is the part of the answer of a configuration the agent checks: what follows "data": up to the last
// character, without the white space of Java (\s: space, \t, \n, \x0B, \f, \r); false without "data":.
func ConfigData(body []byte) (string, bool) {
	s := string(body)
	const marker = `"data":`
	pos := strings.Index(s, marker)
	if pos < 0 || len(s) < pos+len(marker)+1 {
		return "", false
	}
	return strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\n', '\x0b', '\f', '\r':
			return -1
		}
		return r
	}, s[pos+len(marker):len(s)-1]), true
}
