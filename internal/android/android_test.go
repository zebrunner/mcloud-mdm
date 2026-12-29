package android

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/zebrunner/mcloud-mdm/internal/agentauth"
	"github.com/zebrunner/mcloud-mdm/internal/headwind"
)

// fake is Headwind MDM in memory: the endpoints mcloud-mdm uses
type fake struct {
	mu      sync.Mutex
	configs map[int]map[string]any
	apps    map[int][]map[string]any
	devices map[string]*headwind.Device
	pushes  []map[string]any
	logins  int
	nextID  int
}

func newFake() *fake {
	f := &fake{configs: map[int]map[string]any{}, apps: map[int][]map[string]any{}, devices: map[string]*headwind.Device{}, nextID: 10}
	f.configs[1] = map[string]any{"id": 1.0, "name": "Common - Minimal", "appPermissions": "GRANTALL", "password": "12345678"}
	f.apps[1] = []map[string]any{
		{"id": 101.0, "pkg": AgentPackage, "selected": true, "action": 1.0, "url": "https://h-mdm.com/files/hmdm-6.40-os.apk"},
		{"pkg": "com.hmdm.pager", "selected": true, "action": 1.0, "url": "https://h-mdm.com/files/pager-1.02.apk"},
		{"pkg": "com.android.chrome", "selected": false, "action": 1.0},
	}
	return f
}

func (f *fake) ok(w http.ResponseWriter, data any) {
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "OK", "data": data})
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/rest/public/jwt/login" {
		var c map[string]string
		_ = json.NewDecoder(r.Body).Decode(&c)
		if c["login"] != "admin" || c["password"] != headwind.PasswordHash("secret") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.logins++
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": "t" + strconv.Itoa(f.logins)})
		return
	}
	// the first token expires: the client logs in again
	if r.Header.Get("Authorization") != "Bearer t"+strconv.Itoa(f.logins) || f.logins < 2 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/rest/private")
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	switch {
	case path == "/devices/search":
		items := []*headwind.Device{}
		for _, d := range f.devices {
			items = append(items, d)
		}
		f.ok(w, map[string]any{"devices": map[string]any{"items": items}})
	case path == "/devices" && r.Method == http.MethodPut:
		raw, _ := json.Marshal(body)
		var d headwind.Device
		_ = json.Unmarshal(raw, &d)
		if d.ID == 0 {
			f.nextID++
			d.ID = f.nextID
		}
		f.devices[d.Number] = &d
		f.ok(w, nil)
	case strings.HasPrefix(path, "/devices/") && r.Method == http.MethodDelete:
		id, _ := strconv.Atoi(strings.TrimPrefix(path, "/devices/"))
		for n, d := range f.devices {
			if d.ID == id {
				delete(f.devices, n)
			}
		}
		f.ok(w, nil)
	case path == "/configurations/search":
		list := []map[string]any{}
		for _, c := range f.configs {
			list = append(list, c)
		}
		f.ok(w, list)
	case path == "/configurations/copy":
		f.nextID++
		id := f.nextID
		from := int(body["id"].(float64))
		c := map[string]any{}
		for k, v := range f.configs[from] {
			c[k] = v
		}
		c["id"], c["name"] = float64(id), body["name"]
		f.configs[id] = c
		f.apps[id] = append([]map[string]any{}, f.apps[from]...)
		f.ok(w, nil)
	case strings.HasPrefix(path, "/configurations/applications/"):
		id, _ := strconv.Atoi(strings.TrimPrefix(path, "/configurations/applications/"))
		f.ok(w, f.apps[id])
	case path == "/configurations" && r.Method == http.MethodPut:
		id := int(body["id"].(float64))
		apps, _ := body["applications"].([]any)
		f.apps[id] = nil
		for _, a := range apps {
			am := a.(map[string]any)
			am["selected"] = true
			f.apps[id] = append(f.apps[id], am)
		}
		delete(body, "applications")
		f.configs[id] = body
		f.ok(w, nil)
	case strings.HasPrefix(path, "/configurations/") && r.Method == http.MethodGet:
		id, _ := strconv.Atoi(strings.TrimPrefix(path, "/configurations/"))
		f.ok(w, f.configs[id])
	case strings.HasPrefix(path, "/configurations/") && r.Method == http.MethodDelete:
		id, _ := strconv.Atoi(strings.TrimPrefix(path, "/configurations/"))
		delete(f.configs, id)
		f.ok(w, nil)
	case path == "/push":
		f.pushes = append(f.pushes, body)
		f.ok(w, nil)
	default:
		http.NotFound(w, r)
	}
}

func setup(t *testing.T) (*fake, *Manager) {
	f := newFake()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &Manager{HW: headwind.New(srv.URL, "admin", "secret"), PublicURL: "https://hmdm.example.com",
		Secret: "0123456789abcdef"}
}

func TestEnrollCreatesFarmConfiguration(t *testing.T) {
	f, m := setup(t)
	s, err := m.Enroll("8XKX0000A", "Pixel_3_XL", "")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Configure, "--arg https://hmdm.example.com --extra deviceId:s:8XKX0000A --extra secret:s:0123456789abcdef --extra token:s:0123456789abcdef") {
		t.Errorf("setup command: %s", s.Configure)
	}
	m.MQTTPort, m.CA, m.PublicURL = 31443, []byte{1, 2, 3}, "https://demo.example.com/hmdm"
	if s2, _ := m.Enroll("8XKX0000A", "", ""); !strings.Contains(s2.Configure, "--arg https://demo.example.com --extra") ||
		!strings.HasSuffix(s2.Configure, " --extra serverProject:s:hmdm --extra mqttPort:i:31443 --extra ca:s:AQID") {
		t.Errorf("TLS setup under a path: %s", s2.Configure)
	}
	// the staged form: the same setup as JSON for the stdin of content write
	st, err := s.Staged.StagedJSON()
	if err != nil || st != `{"baseUrl":"https://hmdm.example.com","deviceId":"8XKX0000A","secret":"0123456789abcdef","token":"0123456789abcdef"}` {
		t.Errorf("staged: %s %v", st, err)
	}
	pin := "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	m.Pins = pin + "," + pin
	if s3, _ := m.Enroll("8XKX0000A", "", ""); !strings.HasSuffix(s3.Configure, " --extra ca:s:AQID --extra pin:s:"+m.Pins) {
		t.Errorf("the pins in the argument form: %s", s3.Configure)
	} else if st, _ := s3.Staged.StagedJSON(); st != `{"baseUrl":"https://demo.example.com","serverProject":"hmdm","deviceId":"8XKX0000A",`+
		`"secret":"0123456789abcdef","token":"0123456789abcdef","mqttPort":31443,"ca":"AQID","pin":"`+m.Pins+`"}` {
		t.Errorf("staged with everything: %s", st)
	}
	m.Pins, m.MQTTPort, m.CA, m.PublicURL = "", 0, nil, "https://hmdm.example.com"
	if got := m.StagedRelease("8XKX0000A"); got != `{"token":"0123456789abcdef"}` {
		t.Errorf("staged release: %s", got)
	}
	if m.StagedRelease("") != "" || m.ReleaseCommand("") != "" {
		t.Error("a release without the serial of the device")
	}
	if s.Release != "content call --uri content://com.hmdm.launcher.mcloud --method release --extra token:s:0123456789abcdef" {
		t.Errorf("release command: %s", s.Release)
	}
	for _, c := range s.ADB {
		if strings.Contains(c, "install -t") {
			t.Errorf("the agent is no test-only app: %s", c)
		}
	}
	d := f.devices["8XKX0000A"]
	cfg := f.configs[d.ConfigurationID]
	if cfg["name"] != "mcloud-8XKX0000A" || cfg["runDefaultLauncher"] != true || cfg["appPermissions"] != "ASKALL" ||
		cfg["permissive"] != true || cfg["password"] == "12345678" {
		t.Errorf("configuration: %v", cfg)
	}
	if apps := f.apps[d.ConfigurationID]; len(apps) != 1 || apps[0]["pkg"] != AgentPackage {
		t.Errorf("only the agent may stay in the configuration: %v", apps)
	}
	// a second enrollment reuses the configuration
	if _, err := m.Enroll("8XKX0000A", "", ""); err != nil || len(f.configs) != 2 {
		t.Errorf("enroll again: %v, %d configurations", err, len(f.configs))
	}
	if f.devices["8XKX0000A"].Description != "Pixel_3_XL" {
		t.Errorf("the name is kept: %q", f.devices["8XKX0000A"].Description)
	}
}

func TestEnrollDeviceSecret(t *testing.T) {
	_, m := setup(t)
	reg, err := agentauth.OpenRegistry(t.TempDir() + "/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	m.Keys = &agentauth.Keys{Device: "0123456789abcdef0123456789abcdef", Shared: m.Secret, SharedAllowed: true}
	m.Agents = reg
	secret := m.Keys.Secret("8XKX0000A")
	s, err := m.Enroll("8XKX0000A", "", "")
	if err != nil {
		t.Fatal(err)
	}
	// the agents before the update keep the shared secret, the new ones get the secret of their device and may still
	// hold the shared one (the legacy token of their first setup with it)
	if s.Staged == nil || s.Staged.Secret != m.Secret || s.Secret != m.Secret || s.DeviceSecret != secret {
		t.Errorf("both forms: %+v", s)
	}
	st, _ := s.StagedDevice.StagedJSON()
	if st != `{"baseUrl":"https://hmdm.example.com","deviceId":"8XKX0000A","secret":"`+secret+`","token":"`+secret+
		`","auth":"device","legacyToken":"0123456789abcdef"}` {
		t.Errorf("staged device: %s", st)
	}
	if !strings.HasSuffix(s.ConfigureDevice, "--extra secret:s:"+secret+" --extra token:s:"+secret+
		" --extra auth:s:device --extra legacyToken:s:0123456789abcdef") || !strings.Contains(s.ADB[3], s.ConfigureDevice) || s.ADB[2] != "adb -s 8XKX0000A shell pm grant "+AgentPackage+" "+SecurePermission {
		t.Errorf("device command: %s %v", s.ConfigureDevice, s.ADB)
	}
	if got := m.StagedReleaseDevice("8XKX0000A"); got != `{"legacyToken":"0123456789abcdef","token":"`+secret+`"}` {
		t.Errorf("staged release: %s", got)
	}
	if got := m.ReleaseCommandDevice("8XKX0000A"); got != "content call --uri content://com.hmdm.launcher.mcloud --method release "+
		"--extra token:s:"+secret+" --extra legacyToken:s:0123456789abcdef" {
		t.Errorf("release command: %s", got)
	}
	// a key rotation: the secret under the previous key is a token too
	m.Keys.Previous = "fedcba9876543210fedcba9876543210"
	if s, _ := m.Enroll("8XKX0000A", "", ""); s.StagedDevice.PreviousToken != m.Keys.PreviousSecret("8XKX0000A") ||
		s.StagedDevice.Token != secret {
		t.Errorf("rotation: %+v", s.StagedDevice)
	}
	// an agent that used the secret of its device once has no shared secret any more: no setup of it carries the
	// shared secret, the other devices still get it
	if err := reg.Seen("8XKX0000B", agentauth.ModeDevice, "gateway"); err != nil {
		t.Fatal(err)
	}
	m.Keys.Previous = ""
	s, _ = m.Enroll("8XKX0000B", "", "")
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "0123456789abcdef\"") || s.Staged != nil || s.Configure != "" || s.Release != "" ||
		s.StagedDevice.LegacyToken != "" || m.StagedRelease("8XKX0000B") != "" || m.ReleaseCommand("8XKX0000B") != "" ||
		strings.Contains(m.StagedReleaseDevice("8XKX0000B"), "legacy") || strings.Contains(m.ReleaseCommandDevice("8XKX0000B"), "legacy") {
		t.Errorf("the shared secret for an agent with its own secret: %s", raw)
	}
	if m.StagedRelease("8XKX0000A") == "" {
		t.Error("an agent not seen with its own secret may still have the shared secret")
	}
	if err := m.Delete("8XKX0000B"); err != nil {
		t.Fatal(err)
	}
	// MDM_ANDROID_SHARED_SECRET_ALLOWED=false: the shared secret is in no setup
	m.Keys.SharedAllowed = false
	s, _ = m.Enroll("8XKX0000A", "", "")
	raw, _ = json.Marshal(s)
	if strings.Contains(string(raw), "0123456789abcdef\"") || s.Staged != nil || s.Configure != "" || s.Release != "" ||
		m.StagedRelease("8XKX0000A") != "" || m.ReleaseCommand("8XKX0000A") != "" || strings.Contains(m.StagedReleaseDevice("8XKX0000A"), "legacy") {
		t.Errorf("the shared secret is off: %s", raw)
	}
	// the status shows the secret the agent used
	devices, err := m.Devices()
	if err != nil || len(devices) != 1 || devices[0].Auth != "unknown" {
		t.Errorf("not seen: %+v %v", devices, err)
	}
	if err := reg.Seen("8XKX0000A", agentauth.ModeShared, "mqtt"); err != nil {
		t.Fatal(err)
	}
	if d, _ := m.Device("8XKX0000A"); d == nil || d.Auth != "shared" || d.AuthSeenAt == "" {
		t.Errorf("seen: %+v", d)
	}
	// a deleted device starts over: no registry entry
	if err := m.Delete("8XKX0000A"); err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Get("8XKX0000A"); ok {
		t.Error("the registry keeps a deleted device")
	}
}

func TestEnrollRejectsSerials(t *testing.T) {
	_, m := setup(t)
	for _, serial := range []string{"", "192.168.1.5:5555", "a b", "x;rm"} {
		if _, err := m.Enroll(serial, "", ""); err == nil {
			t.Errorf("%q accepted", serial)
		}
	}
}

func TestPresets(t *testing.T) {
	f, m := setup(t)
	if _, err := m.Enroll("SER001", "", ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bluetooth-off", "erase-off", "swupdate-postpone"} {
		if err := m.SetPreset("SER001", name, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	cfg := f.configs[f.devices["SER001"].ConfigurationID]
	if cfg["restrictions"] != "no_bluetooth,no_factory_reset" || cfg["bluetooth"] != false || cfg["systemUpdateType"] != 3.0 {
		t.Errorf("on: %v", cfg)
	}
	devices, err := m.Devices()
	if err != nil || len(devices) != 1 || !devices[0].Presets["bluetooth-off"] || devices[0].Presets["wifi-locked"] || !devices[0].Pending {
		t.Errorf("devices: %+v %v", devices, err)
	}
	if d, err := m.Device("SER001"); err != nil || d == nil || !d.Presets["erase-off"] {
		t.Errorf("device: %+v %v", d, err)
	}
	if d, err := m.Device("NOPE01"); err != nil || d != nil {
		t.Errorf("unknown device: %+v %v", d, err)
	}
	if err := m.SetPreset("SER001", "bluetooth-off", false, nil); err != nil {
		t.Fatal(err)
	}
	cfg = f.configs[f.devices["SER001"].ConfigurationID]
	if cfg["restrictions"] != "no_factory_reset" || cfg["bluetooth"] != nil {
		t.Errorf("off: %v", cfg)
	}
	if err := m.SetPreset("SER001", "no-such", true, nil); err == nil {
		t.Error("an unknown preset is accepted")
	}
	if err := m.SetPreset("SER002", "erase-off", true, nil); err == nil {
		t.Error("an unknown device is accepted")
	}
}

func TestCommandsAndDelete(t *testing.T) {
	f, m := setup(t)
	if _, err := m.Enroll("SER001", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.Send("SER001", "run-app", map[string]string{"pkg": "com.android.settings"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Send("SER001", "release", nil); err != nil {
		t.Fatal(err)
	}
	if len(f.pushes) != 2 || f.pushes[0]["messageType"] != "runApp" || f.pushes[0]["payload"] != `{"pkg":"com.android.settings"}` ||
		f.pushes[1]["messageType"] != "mcloudRelease" || f.pushes[1]["payload"] != nil {
		t.Errorf("pushes: %v", f.pushes)
	}
	if h := m.History(); len(h) != 2 || h[0].Name != "release" || h[1].Payload != `{"pkg":"com.android.settings"}` {
		t.Errorf("history: %+v", h)
	}
	for _, pkg := range []string{"", "settings", "com.x;reboot", AgentPackage} {
		if err := m.Send("SER001", "clear-app-data", map[string]string{"pkg": pkg}); err == nil {
			t.Errorf("package %q accepted", pkg)
		}
	}
	if err := m.Send("SER002", "reboot", nil); err == nil {
		t.Error("an unknown device is accepted")
	}
	if err := m.Delete("SER001"); err != nil {
		t.Fatal(err)
	}
	if len(f.devices) != 0 || len(f.configs) != 1 {
		t.Errorf("left: %v %v", f.devices, f.configs)
	}
}

func TestLoginRefused(t *testing.T) {
	f := newFake()
	srv := httptest.NewServer(f)
	defer srv.Close()
	if err := headwind.New(srv.URL, "admin", "wrong").Ping(); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("wrong password: %v", err)
	}
}

func TestPayloads(t *testing.T) {
	cases := []struct {
		name, push, payload string
		args                map[string]string
	}{
		{"sync", "configUpdated", "", nil},
		{"run-command", "runCommand", `{"command":"id"}`, map[string]string{"command": "id"}},
		{"run-app", "runApp", `{"data":"https://x.example","extra":{"n":1},"pkg":"com.android.chrome"}`,
			map[string]string{"pkg": "com.android.chrome", "data": "https://x.example", "extra": `{"n": 1}`}},
		{"grant-permissions", "grantPermissions", `{"mode":"default","pkg":["com.a.b","com.c.d"]}`,
			map[string]string{"pkg": "com.a.b, com.c.d", "mode": "default"}},
		{"intent", "intent", `{"action":"android.settings.WIFI_SETTINGS"}`, map[string]string{"action": "android.settings.WIFI_SETTINGS"}},
		{"purge-dir", "purgeDir", `{"path":"Download","recursive":"1"}`, map[string]string{"path": "/Download/", "recursive": "1"}},
		{"purge-dir", "purgeDir", `{"path":"Download"}`, map[string]string{"path": "Download", "recursive": ""}},
		{"raw", "myPlugin", `{"a":"b"}`, map[string]string{"type": "myPlugin", "payload": `{"a":"b"}`}},
		{"raw", "reboot", "", map[string]string{"type": "reboot"}},
	}
	for _, tc := range cases {
		push, payload, err := command(tc.name).payload(tc.args)
		if err != nil || push != tc.push || payload != tc.payload {
			t.Errorf("%s %v: %q %q %v", tc.name, tc.args, push, payload, err)
		}
	}
	bad := []struct {
		name string
		args map[string]string
	}{
		{"run-command", nil},
		{"delete-dir", map[string]string{"path": "/"}},
		{"delete-dir", map[string]string{"path": "Download/../.."}},
		{"intent", map[string]string{"action": "a b"}},
		{"run-app", map[string]string{"pkg": "com.a.b", "extra": "[1]"}},
		{"grant-permissions", map[string]string{"pkg": "com.a.b", "mode": "deny"}},
		{"grant-permissions", map[string]string{"pkg": " , "}},
		{"uninstall-app", map[string]string{"pkg": AgentPackage}},
		{"raw", map[string]string{"type": "mcloudRelease"}},
		{"raw", map[string]string{"type": "mcloudWipe"}},
		{"raw", map[string]string{"type": "a b"}},
	}
	for _, tc := range bad {
		if _, _, err := command(tc.name).payload(tc.args); err == nil {
			t.Errorf("%s %v accepted", tc.name, tc.args)
		}
	}
	for _, c := range Commands {
		if c.Group == "" || c.Hint == "" || (c.Push == "" && c.Name != "raw") {
			t.Errorf("incomplete command %+v", c)
		}
	}
}
