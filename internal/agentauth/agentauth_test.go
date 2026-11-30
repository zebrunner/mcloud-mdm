package agentauth

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

const testKey = "0123456789abcdef0123456789abcdef"

// The vectors are computed by Python (hmac, hashlib): the agent computes the same values in Java.
func TestVectors(t *testing.T) {
	k := &Keys{Device: testKey}
	secret := k.Secret("SER001")
	if secret != "6dc6ca97a278b7cf2c3be6f6fd0bcffba0049e7cd856ef0e9427ca41b2b3fe21" {
		t.Errorf("secret %s", secret)
	}
	if got := MQTTPassword(secret, "SER001"); got != "44baf450c6df9b629ed7546f03c4cad73fc76f34fbb42440491c00d52f32cb1b" {
		t.Errorf("mqtt %s", got)
	}
	if got := RequestSignature(secret, "SER001", "get", "/hmdm/rest/public/sync/configuration/SER001", BodyHash(nil)); got !=
		"c669afaebf51784b2d296d2b8f913e20c47ddc8692bf71c11a03e0365aea04c8" {
		t.Errorf("request %s", got)
	}
	if got := PushSignature(secret, "SER001", 42, `{messageType: "configUpdated"}`); got !=
		"5adf796a6248f3e42122e9fab0bf46367a8dbe981ea119a28ed7490c3ad5b42e" {
		t.Errorf("push %s", got)
	}
	if k.Secret("SER002") == secret || (&Keys{Device: testKey + "x"}).Secret("SER001") == secret {
		t.Error("the secret depends on the serial and the key")
	}
}

func TestKeys(t *testing.T) {
	var none *Keys
	if none.Enabled() || none.Secret("S") != "" || none.PreviousSecret("S") != "" || len(none.Secrets("S")) != 0 {
		t.Error("no keys")
	}
	k := &Keys{Device: testKey, Previous: "fedcba9876543210fedcba9876543210"}
	creds := k.Secrets("SER001")
	if len(creds) != 2 || creds[0].Mode != ModeDevice || creds[1].Mode != ModePrevious || creds[0].Secret == creds[1].Secret {
		t.Errorf("secrets %+v", creds)
	}
	if (&Keys{Previous: "x"}).PreviousSecret("S") != "" {
		t.Error("a previous key without a key")
	}
}

func TestEqualAndLegacy(t *testing.T) {
	if !Equal("ABCdef", "abcDEF") || Equal("", "") || Equal("ab", "abc") {
		t.Error("Equal")
	}
	// CryptoUtil.getSHA1String of Headwind MDM: upper case hex
	if got := LegacySignature("abc"); got != "A9993E364706816ABA3E25717850C26C9CD0D89D" {
		t.Errorf("sha1 %s", got)
	}
	if LegacyMQTTPassword("s") != LegacySignature("hmdms") {
		t.Error("the MQTT password of hmdm")
	}
}

func TestConfigData(t *testing.T) {
	for body, want := range map[string]string{
		`{"status":"OK","message":null,"data":{"a": 1,` + "\n\t" + `"b":"x y"}}`: `{"a":1,"b":"xy"}`,
		`{"status":"OK","data":[]}`: `[]`,
	} {
		if got, ok := ConfigData([]byte(body)); !ok || got != want {
			t.Errorf("%s: %q %v", body, got, ok)
		}
	}
	for _, body := range []string{`{"status":"ERROR"}`, ``, `"data":`} {
		if _, ok := ConfigData([]byte(body)); ok {
			t.Errorf("%q: no data", body)
		}
	}
}

func TestRegistry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agents.json")
	r, err := OpenRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	r.Now = func() time.Time { return now }
	if err := r.Seen("SER001", ModeShared, "http"); err != nil {
		t.Fatal(err)
	}
	if r.Migrated("SER001") {
		t.Error("the shared secret is no migration")
	}
	if err := r.Seen("SER001", ModeDevice, "mqtt"); err != nil {
		t.Fatal(err)
	}
	if !r.Migrated("SER001") {
		t.Error("migrated")
	}
	// the file keeps the migration over restarts
	again, err := OpenRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := again.Get("SER001")
	if !ok || !again.Migrated("SER001") || s.Mode != ModeDevice || s.Via != "mqtt" || s.DeviceSince != "2026-11-28T10:00:00Z" {
		t.Errorf("after a restart: %+v %v", s, ok)
	}
	var forgotten []string
	again.OnForget(func(serial string) { forgotten = append(forgotten, serial) })
	if err := again.Forget("SER001"); err != nil {
		t.Fatal(err)
	}
	if again.Migrated("SER001") || len(forgotten) != 1 || len(again.All()) != 0 {
		t.Errorf("forgotten: %v %v", forgotten, again.All())
	}
	if third, _ := OpenRegistry(path); third.Migrated("SER001") {
		t.Error("the file forgot it too")
	}
}

func TestSequence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seq")
	s, err := OpenSequence(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.UnixMilli(1_000_000)
	s.Now = func() time.Time { return now }
	a, _ := s.Next()
	b, _ := s.Next()
	if a != 1_000_000 || b != 1_000_001 {
		t.Errorf("%d %d", a, b)
	}
	// the clock goes back, the service restarts: the numbers still grow
	now = time.UnixMilli(5)
	again, err := OpenSequence(path)
	if err != nil {
		t.Fatal(err)
	}
	again.Now = s.Now
	if c, _ := again.Next(); c != 1_000_002 {
		t.Errorf("after a restart with an old clock: %d", c)
	}
}

func TestKnown(t *testing.T) {
	calls := 0
	list := []string{"SER001"}
	var fail error
	now := time.Unix(0, 0)
	k := &Known{TTL: time.Minute, MinRefresh: 10 * time.Second, Now: func() time.Time { return now },
		List: func() ([]string, error) { calls++; return list, fail }}
	if ok, err := k.Known("SER001"); !ok || err != nil || calls != 1 {
		t.Errorf("first: %v %v %d", ok, err, calls)
	}
	if ok, _ := k.Known("SER001"); !ok || calls != 1 {
		t.Error("cached")
	}
	// a new device is read again, at most once per MinRefresh
	list = []string{"SER001", "SER002"}
	if ok, _ := k.Known("SER002"); ok || calls != 1 {
		t.Errorf("an unknown one within MinRefresh of the last read: %d", calls)
	}
	now = now.Add(11 * time.Second)
	if ok, _ := k.Known("SER002"); !ok || calls != 2 {
		t.Errorf("new device: %d", calls)
	}
	if ok, _ := k.Known("SER003"); ok || calls != 2 {
		t.Errorf("an unknown one within MinRefresh: %d", calls)
	}
	// Headwind MDM fails: the last list
	now = now.Add(2 * time.Minute)
	fail = errors.New("down")
	if ok, err := k.Known("SER002"); !ok || err != nil {
		t.Errorf("the last list: %v %v", ok, err)
	}
	k.Forget("SER002")
	now = now.Add(time.Second)
	if ok, _ := k.Known("SER002"); ok {
		t.Error("forgotten")
	}
	// an enrollment adds the device before Headwind MDM is read again
	k.Add("SER009")
	if ok, _ := k.Known("SER009"); !ok {
		t.Error("added")
	}
	// never read: fail closed
	never := &Known{TTL: time.Minute, List: func() ([]string, error) { return nil, errors.New("down") }}
	if ok, err := never.Known("SER001"); ok || err == nil {
		t.Error("never read")
	}
}
