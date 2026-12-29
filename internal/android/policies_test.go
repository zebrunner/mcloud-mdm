package android

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zebrunner/mcloud-mdm/internal/headwind"
)

func TestAgentPresets(t *testing.T) {
	f, m := setup(t)
	m.Now = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	if _, err := m.Enroll("SER001", "", ""); err != nil {
		t.Fatal(err)
	}
	// an agent not seen yet passes (launcherVersion is the version of the configuration), an older one is refused
	f.devices["SER001"].LauncherVersion = "6.40"
	if err := m.SetPreset("SER001", "screen-on", true, nil); err != nil {
		t.Errorf("unknown agent: %v", err)
	}
	installed(f, "SER001", "6.40.2-mcloud")
	if err := m.SetPreset("SER001", "screen-on", true, nil); err == nil || !strings.Contains(err.Error(), "6.40.3-mcloud+") {
		t.Errorf("old agent: %v", err)
	}
	if err := m.SetPreset("SER001", "muted", true, nil); err != nil {
		t.Errorf("a restriction works with any agent: %v", err)
	}
	installed(f, "SER001", "6.40.3-mcloud")
	on := map[string]map[string]string{
		"screen-on":       nil,
		"swupdate-freeze": nil,
		"alerts-off":      nil,
		"lockscreen-info": {"text": ""},
		"proxy":           {"proxy": "10.0.0.5:8080"},
		"private-dns":     {"host": "dns.example.com"},
	}
	for name, params := range on {
		if err := m.SetPreset("SER001", name, true, params); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	cfg := f.configs[f.devices["SER001"].ConfigurationID]
	raw, _ := json.Marshal(cfg["applicationSettings"])
	settings := map[string]string{}
	for _, s := range cfg["applicationSettings"].([]any) {
		sm := s.(map[string]any)
		if sm["applicationId"] != 101.0 || sm["type"] != "STRING" || sm["applicationPkg"] != AgentPackage {
			t.Errorf("setting: %v", sm)
		}
		settings[sm["name"].(string)] = sm["value"].(string)
	}
	want := map[string]string{"mcloud.stayOn": "1", "mcloud.freeze": "11-30", "mcloud.hideAlerts": "1",
		"mcloud.lockInfo": "%DESCRIPTION% (%NUMBER%)", "proxy": "10.0.0.5:8080", "mcloud.privateDns": "dns.example.com"}
	for k, v := range want {
		if settings[k] != v {
			t.Errorf("%s = %q, want %q: %s", k, settings[k], v, raw)
		}
	}
	if cfg["restrictions"] != "disallow_unmute_device,no_config_cell_broadcasts" {
		t.Errorf("restrictions: %v", cfg["restrictions"])
	}
	// the cache is dropped: the states come from the configuration read by its ID
	m.settings = nil
	d, err := m.Device("SER001")
	if err != nil || d == nil {
		t.Fatal(err)
	}
	for name := range on {
		if !d.Presets[name] {
			t.Errorf("%s is not on: %v", name, d.Presets)
		}
	}
	if d.Presets["keyguard-off"] || d.Presets["playstore-off"] || !d.Presets["muted"] {
		t.Errorf("presets: %v", d.Presets)
	}
	// on again (a set applied again) the freeze keeps its day: Android refuses a moved period
	m.Now = func() time.Time { return time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) }
	if err := m.SetPreset("SER001", "swupdate-freeze", true, nil); err != nil {
		t.Fatal(err)
	}
	if s := headwind.Config(f.configs[f.devices["SER001"].ConfigurationID]).AppSettings(AgentPackage); s["mcloud.freeze"] != "11-30" {
		t.Errorf("the freeze moved: %v", s["mcloud.freeze"])
	}
	// off: the value of off, the setting stays (the agent undoes the policy)
	for _, name := range []string{"proxy", "swupdate-freeze", "alerts-off"} {
		if err := m.SetPreset("SER001", name, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	d, _ = m.Device("SER001")
	if d.Presets["proxy"] || d.Presets["swupdate-freeze"] || d.Presets["alerts-off"] || !d.Presets["screen-on"] {
		t.Errorf("off: %v", d.Presets)
	}
	cfg = f.configs[f.devices["SER001"].ConfigurationID]
	if s := headwind.Config(cfg).AppSettings(AgentPackage); s["proxy"] != "0" || s["mcloud.freeze"] != "0" || s["mcloud.hideAlerts"] != "0" ||
		cfg["restrictions"] != "disallow_unmute_device" {
		t.Errorf("off settings: %v %v", s, cfg["restrictions"])
	}
	for name, params := range map[string]map[string]string{"proxy": {"proxy": "a b:1"}, "private-dns": {"host": "localhost"},
		"lockscreen-info": {"text": "a\nb"}} {
		if err := m.CheckPreset(name, true, params); err == nil {
			t.Errorf("%s %v accepted", name, params)
		}
		if err := m.CheckPreset(name, false, params); err != nil {
			t.Errorf("off needs no parameter: %v", err)
		}
	}
	if err := m.CheckPreset("proxy", true, map[string]string{"proxy": "proxy.lab:70000"}); err == nil {
		t.Error("a port above 65535 accepted")
	}
}

func TestAgentAtLeast(t *testing.T) {
	for _, tc := range []struct {
		have string
		ok   bool
	}{{"", true}, {"6.40.3-mcloud", true}, {"6.40.10-mcloud", true}, {"6.41", true}, {"7.0", true},
		{"6.40.2-mcloud", false}, {"6.40", false}, {"6.39.9", false}, {"x", false}} {
		if AgentAtLeast(tc.have, PolicyAgent) != tc.ok {
			t.Errorf("%q: %v", tc.have, !tc.ok)
		}
	}
}

func TestHealth(t *testing.T) {
	if ParseHealth("") != nil || ParseHealth("custom") != nil || ParseHealth(`{"temp": 30}`) != nil {
		t.Error("not the health of the agent")
	}
	h := ParseHealth(`{"mcloud":1,"temp":47.5,"health":"overheat","plugged":"usb","charging":false,"storage_free_mb":500,"storage_total_mb":64000,"uptime_s":10}`)
	if h == nil || h.Temp != 47.5 || h.Plugged != "usb" {
		t.Fatalf("health: %+v", h)
	}
	got := strings.Join(h.Problems(10), "; ")
	if got != "battery hot: 47.5 C; battery overheat; battery 10%, not charging; storage low: 500 MB free" {
		t.Errorf("problems: %s", got)
	}
	ok := ParseHealth(`{"mcloud":1,"temp":31,"health":"good","plugged":"ac","charging":true,"storage_free_mb":20000,"storage_total_mb":64000}`)
	if p := ok.Problems(80); len(p) != 0 {
		t.Errorf("a healthy device: %v", p)
	}
	// a Pixel with its charging on hold (Battery Defender): overheat at 17.5 C, plugged in, not charging
	defender := ParseHealth(`{"mcloud":1,"temp":17.5,"health":"overheat","plugged":"usb","charging":false,"storage_free_mb":20000,"storage_total_mb":64000}`)
	if p := defender.Problems(74); len(p) != 0 {
		t.Errorf("the charging pause of a Pixel: %v", p)
	}
	defender.Charging = true
	if p := defender.Problems(74); len(p) != 0 {
		t.Errorf("the charging pause of a Pixel, topping up: %v", p)
	}
	defender.Temp = 47
	if p := defender.Problems(74); len(p) != 2 {
		t.Errorf("a hot battery is a problem: %v", p)
	}
	unplugged := ParseHealth(`{"mcloud":1,"temp":31,"health":"good","plugged":"","storage_free_mb":20000,"storage_total_mb":64000}`)
	if p := unplugged.Problems(80); len(p) != 1 || p[0] != "no charger" {
		t.Errorf("unplugged: %v", p)
	}
}

const testCert = `-----BEGIN CERTIFICATE-----
MIIBezCCASGgAwIBAgIUG2jpQm7Z1w5b4bqA3g08w1rPSNYwCgYIKoZIzj0EAwIw
EzERMA8GA1UEAwwIbWl0bS1kZXYwHhcNMjYxMTMwMTIwODEyWhcNMzYxMTI3MTIw
ODEyWjATMREwDwYDVQQDDAhtaXRtLWRldjBZMBMGByqGSM49AgEGCCqGSM49AwEH
A0IABO9FyjR92KIstWkvwrzkKAyGVLfeBUYvjkYtSWJa/KqP9+WukiDj83xPJS92
dGQNcehzlVijT3o6RY/GpQd79lyjUzBRMB0GA1UdDgQWBBRCYdsDzZhC99jXbcnl
SabwbDbKdDAfBgNVHSMEGDAWgBRCYdsDzZhC99jXbcnlSabwbDbKdDAPBgNVHRMB
Af8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIHcI96jmBbHq5CZGg2VSD+6EdbtF
oH7v7AUcW5T+rV7pAiEA9wr3ZwFGaLbyoz6qqe/T2YjMeUSi5r9ymeH6+iwiunY=
-----END CERTIFICATE-----`

func TestPolicyCommands(t *testing.T) {
	f, m := setup(t)
	if _, err := m.Enroll("SER001", "", ""); err != nil {
		t.Fatal(err)
	}
	push, payload, err := command("ca-cert").payload(map[string]string{"pem": testCert})
	var obj map[string]string
	_ = json.Unmarshal([]byte(payload), &obj)
	if der, _ := base64.StdEncoding.DecodeString(obj["pem"]); err != nil || push != "mcloudCaCert" || len(der) < 100 {
		t.Errorf("ca-cert: %s %s %v", push, payload, err)
	}
	if _, p, err := command("ca-cert").payload(map[string]string{"mode": "remove-all"}); err != nil || p != `{"mode":"remove-all"}` {
		t.Errorf("remove-all: %s %v", p, err)
	}
	if err := m.Send("SER001", "wifi", map[string]string{"ssid": "Lab", "password": "secret-pass", "hidden": "1"}); err != nil {
		t.Fatal(err)
	}
	last := f.pushes[len(f.pushes)-1]
	if last["messageType"] != "mcloudWifi" || !strings.Contains(last["payload"].(string), `"password":"secret-pass"`) {
		t.Errorf("wifi push: %v", last)
	}
	if h := m.History()[0]; strings.Contains(h.Payload, "secret-pass") || !strings.Contains(h.Payload, `"password":"***"`) {
		t.Errorf("the history keeps the password: %s", h.Payload)
	}
	ok := []struct {
		name, payload string
		args          map[string]string
	}{
		{"wifi", `{"mode":"forget","security":"wpa2","ssid":"Lab"}`, map[string]string{"mode": "forget", "ssid": "Lab", "security": "wpa2"}},
		{"wifi", `{"security":"open","ssid":"Open"}`, map[string]string{"ssid": "Open", "security": "open"}},
		{"apn", `{"mode":"clear"}`, map[string]string{"mode": "clear"}},
		{"apn", `{"apn":"internet","operator":"26201"}`, map[string]string{"apn": "internet", "operator": "26201"}},
		{"install-app", `{"url":"https://x.example/a.apk"}`, map[string]string{"url": "https://x.example/a.apk"}},
		{"install-app", `{"sha256":"` + strings.Repeat("ab", 32) + `","url":"http://x/a.apk"}`,
			map[string]string{"url": "http://x/a.apk", "sha256": strings.Repeat("AB", 32)}},
		{"app-config", `{"config":{"debug":true},"pkg":"com.example.app"}`, map[string]string{"pkg": "com.example.app", "config": `{"debug": true}`}},
		{"uninstall-block", `{"mode":"allow","pkg":["com.a.b"]}`, map[string]string{"pkg": "com.a.b", "mode": "allow"}},
		{"hide-app", `{"pkg":["com.android.chrome"]}`, map[string]string{"pkg": "com.android.chrome"}},
		{"bugreport", ``, nil},
	}
	for _, tc := range ok {
		if _, p, err := command(tc.name).payload(tc.args); err != nil || p != tc.payload {
			t.Errorf("%s %v: %s %v", tc.name, tc.args, p, err)
		}
	}
	bad := []struct {
		name string
		args map[string]string
	}{
		{"ca-cert", map[string]string{"pem": "not a certificate"}},
		{"ca-cert", map[string]string{"mode": "install"}},
		{"wifi", map[string]string{"ssid": "Lab"}},
		{"wifi", map[string]string{"ssid": "Lab", "password": "short"}},
		{"apn", map[string]string{"mode": "set"}},
		{"apn", map[string]string{"apn": "internet", "operator": "26-01"}},
		{"install-app", map[string]string{"url": "http://x/a.apk"}},
		{"install-app", map[string]string{"url": "https://x/a.apk", "sha256": "abc"}},
		{"hide-app", map[string]string{"pkg": AgentPackage}},
	}
	for _, tc := range bad {
		if _, _, err := command(tc.name).payload(tc.args); err == nil {
			t.Errorf("%s %v accepted", tc.name, tc.args)
		}
	}
	// an agent before the commands of mcloud-mdm is refused
	installed(f, "SER001", "6.40.2-mcloud")
	if err := m.Send("SER001", "bugreport", nil); err == nil || !strings.Contains(err.Error(), "6.40.3-mcloud+") {
		t.Errorf("old agent: %v", err)
	}
	if err := m.Send("SER001", "reboot", nil); err != nil {
		t.Errorf("an old command works with an old agent: %v", err)
	}
}

// installed reports the version of the agent the device has (its device info)
func installed(f *fake, serial, version string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.devices[serial].Info = &headwind.DeviceInfo{Applications: []headwind.InstalledApp{{Pkg: AgentPackage, Version: version}}}
}

func TestSecurePresets(t *testing.T) {
	f, m := setup(t)
	if _, err := m.Enroll("SER001", "", ""); err != nil {
		t.Fatal(err)
	}
	installed(f, "SER001", "6.40.3-mcloud")
	if err := m.SetPreset("SER001", "battery-limit", true, nil); err == nil || !strings.Contains(err.Error(), "6.40.4-mcloud+") {
		t.Errorf("an agent before the secure settings: %v", err)
	}
	installed(f, "SER001", "6.40.4-mcloud")
	for _, name := range []string{"battery-limit", "power-menu-off"} {
		if err := m.SetPreset("SER001", name, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	s := headwind.Config(f.configs[f.devices["SER001"].ConfigurationID]).AppSettings(AgentPackage)
	if s["mcloud.batteryLimit"] != "1" || s["mcloud.powerGuard"] != "1" {
		t.Errorf("settings: %v", s)
	}
	// the agent reports no grant: the device needs a new enrollment
	f.mu.Lock()
	f.devices["SER001"].Custom3 = `{"mcloud":1,"temp":30,"health":"good","plugged":"usb","charging":true,"storage_free_mb":9000,"storage_total_mb":64000,"secure":false}`
	f.mu.Unlock()
	d, err := m.Device("SER001")
	if err != nil || d == nil || !d.Presets["battery-limit"] || !d.Presets["power-menu-off"] ||
		strings.Join(d.Problems, ";") != "no WRITE_SECURE_SETTINGS: enroll again" {
		t.Errorf("device: %+v %v", d, err)
	}
	if err := m.SetPreset("SER001", "power-menu-off", false, nil); err != nil {
		t.Fatal(err)
	}
	if d, _ := m.Device("SER001"); d.Presets["power-menu-off"] || len(d.Problems) != 1 {
		t.Errorf("off: %+v", d)
	}
	f.mu.Lock()
	f.devices["SER001"].Custom3 = strings.Replace(f.devices["SER001"].Custom3, `"secure":false`, `"secure":true`, 1)
	f.mu.Unlock()
	if d, _ := m.Device("SER001"); len(d.Problems) != 0 {
		t.Errorf("granted: %v", d.Problems)
	}
}

func TestFRPPresets(t *testing.T) {
	f, m := setup(t)
	if _, err := m.Enroll("SER001", "", ""); err != nil {
		t.Fatal(err)
	}
	installed(f, "SER001", "6.40.5-mcloud")
	if err := m.SetPreset("SER001", "frp-off", true, nil); err == nil || !strings.Contains(err.Error(), "6.40.6-mcloud+") {
		t.Errorf("an agent before the FRP policy: %v", err)
	}
	installed(f, "SER001", "6.40.6-mcloud")
	// no account given and none of the farm
	if err := m.SetPreset("SER001", "frp-accounts", true, nil); err == nil || !strings.Contains(err.Error(), "MDM_ANDROID_FRP_ACCOUNTS") {
		t.Errorf("no account: %v", err)
	}
	if err := m.CheckPreset("frp-accounts", true, map[string]string{"accounts": "user@example.com"}); err == nil {
		t.Error("an email accepted as an account ID")
	}
	if err := m.SetPreset("SER001", "frp-accounts", true, map[string]string{"accounts": " 100000000000000000001, 100000000000000000002 "}); err != nil {
		t.Fatal(err)
	}
	settings := func() map[string]string {
		return headwind.Config(f.configs[f.devices["SER001"].ConfigurationID]).AppSettings(AgentPackage)
	}
	if s := settings(); s["mcloud.frpAccounts"] != "100000000000000000001,100000000000000000002" {
		t.Errorf("the accounts given: %v", s)
	}
	// the parameter empty: the accounts of the farm
	m.FRPAccounts = "100000000000000000003"
	if err := m.CheckPreset("frp-accounts", true, nil); err != nil {
		t.Errorf("the accounts of the farm: %v", err)
	}
	if err := m.SetPreset("SER001", "frp-accounts", true, map[string]string{"accounts": ""}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetPreset("SER001", "frp-off", true, nil); err != nil {
		t.Fatal(err)
	}
	if s := settings(); s["mcloud.frpAccounts"] != "100000000000000000003" || s["mcloud.frpOff"] != "1" {
		t.Errorf("the accounts of the farm and FRP off: %v", s)
	}
	if d, err := m.Device("SER001"); err != nil || !d.Presets["frp-off"] || !d.Presets["frp-accounts"] {
		t.Errorf("on: %+v %v", d, err)
	}
	for _, name := range []string{"frp-off", "frp-accounts"} {
		if err := m.SetPreset("SER001", name, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	if s := settings(); s["mcloud.frpAccounts"] != "0" || s["mcloud.frpOff"] != "0" {
		t.Errorf("off clears the policy: %v", s)
	}
	if d, _ := m.Device("SER001"); d.Presets["frp-off"] || d.Presets["frp-accounts"] {
		t.Errorf("off: %v", d.Presets)
	}
}

func TestFRPAccounts(t *testing.T) {
	for in, want := range map[string]string{"": "", "1": "1", "1, 2 2\t3,,1": "1,2,3"} {
		if got, err := FRPAccounts(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"user@example.com", "12a", strings.Repeat("1", 31), "1,2,3,4,5,6,7,8,9,10,11"} {
		if _, err := FRPAccounts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestWipe(t *testing.T) {
	f, m := setup(t)
	if _, err := m.Enroll("SER001", "", ""); err != nil {
		t.Fatal(err)
	}
	installed(f, "SER001", "6.40.6-mcloud")
	// the device leaves MDM: never without the word of the confirmation
	for _, args := range []map[string]string{nil, {"confirm": "wipe"}, {"confirm": "yes"}} {
		if err := m.Send("SER001", "wipe", args); err == nil || !strings.Contains(err.Error(), "type WIPE to confirm") {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := m.Send("SER001", "wipe", map[string]string{"confirm": "WIPE"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Send("SER001", "wipe", map[string]string{"confirm": " WIPE ", "external": "1"}); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	pushes := f.pushes
	f.mu.Unlock()
	if len(pushes) != 2 || pushes[0]["messageType"] != "mcloudWipe" || pushes[0]["payload"] != nil ||
		pushes[1]["messageType"] != "mcloudWipe" || pushes[1]["payload"] != `{"external":"1"}` {
		t.Errorf("pushes: %v", pushes)
	}
	installed(f, "SER001", "6.40.5-mcloud")
	if err := m.Send("SER001", "wipe", map[string]string{"confirm": "WIPE"}); err == nil || !strings.Contains(err.Error(), "6.40.6-mcloud+") {
		t.Errorf("an agent before the wipe: %v", err)
	}
}
