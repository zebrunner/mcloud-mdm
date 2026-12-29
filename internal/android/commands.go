package android

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zebrunner/mcloud-mdm/internal/headwind"
)

// Param is an argument of a command: a key of the JSON payload of its push message.
type Param struct {
	Key   string `json:"key"`
	Title string `json:"title"`
	// Type: package, packages (comma separated, sent as a list), path (of the shared storage), text, uri,
	// action (an intent action), json (an object), bool ("1" when on), select (Options), secret (a password: the key
	// "password", never in the history nor in a saved set or a schedule), pem (an X.509 certificate, sent as base64 DER), sha256 (64 hex digits)
	Type     string   `json:"type"`
	Required bool     `json:"required,omitempty"`
	Default  string   `json:"default,omitempty"`
	Options  []string `json:"options,omitempty"`
	Hint     string   `json:"hint,omitempty"`
}

// Command is a push message of the agent; the agent writes what it did into the device log of Headwind MDM.
type Command struct {
	Name   string  `json:"name"`
	Group  string  `json:"group"`
	Title  string  `json:"title"`
	Hint   string  `json:"hint"`
	Push   string  `json:"push"`
	Params []Param `json:"params,omitempty"`
	Danger bool    `json:"danger,omitempty"`
	// Agent is the oldest agent that runs the command: an older one is refused
	Agent string `json:"agent,omitempty"`
	// Confirm is the word the admin types to send the command (the device leaves MDM): it runs once, never from a
	// set or a schedule
	Confirm string `json:"confirm,omitempty"`
	// check validates the arguments together
	check func(map[string]any) error
}

var (
	packagePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)
	actionPattern  = regexp.MustCompile(`^[A-Za-z0-9_.]+$`)
	pushPattern    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
)

var (
	pkgParam    = Param{Key: "pkg", Title: "package", Type: "package", Required: true, Default: "com.android.settings"}
	extraParam  = Param{Key: "extra", Title: "extras", Type: "json", Hint: `{"key": "value", "n": 1, "on": true}: strings, integers and booleans`}
	dataParam   = Param{Key: "data", Title: "data URI", Type: "uri", Hint: "e.g. https://example.com or package:com.example"}
	pathParam   = Param{Key: "path", Title: "path", Type: "path", Required: true, Hint: "relative to the shared storage (/sdcard), e.g. Download/report.txt"}
	actionParam = Param{Key: "action", Title: "action", Type: "action", Required: true}
	pkgsParam   = Param{Key: "pkg", Title: "packages", Type: "packages", Required: true, Hint: "comma separated"}
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// mode is the mode of the payload, the first option of the select when it is not set
func mode(args map[string]any, first string) string {
	if v, ok := args["mode"].(string); ok && v != "" {
		return v
	}
	return first
}

func checkCA(args map[string]any) error {
	if _, ok := args["pem"]; !ok && mode(args, "install") != "remove-all" {
		return errors.New("certificate is required")
	}
	return nil
}

func checkWifi(args map[string]any) error {
	if mode(args, "add") == "forget" {
		return nil
	}
	security, _ := args["security"].(string)
	if _, ok := args["password"]; !ok && security != "open" {
		return errors.New("password is required for wpa2 and wpa3 (never stored: a saved set asks for it)")
	}
	if p, _ := args["password"].(string); p != "" && (len(p) < 8 || len(p) > 63) {
		return errors.New("password: 8 to 63 characters")
	}
	return nil
}

func checkAPN(args map[string]any) error {
	if _, ok := args["apn"]; !ok && mode(args, "set") == "set" {
		return errors.New("APN is required")
	}
	if op, _ := args["operator"].(string); op != "" && !regexp.MustCompile(`^[0-9]{5,6}$`).MatchString(op) {
		return fmt.Errorf("operator %q: MCC and MNC, 5 or 6 digits", op)
	}
	return nil
}

func checkHide(args map[string]any) error {
	list, _ := args["pkg"].([]string)
	if slices.Contains(list, AgentPackage) {
		return errors.New("the agent cannot hide itself")
	}
	return nil
}

func checkInstall(args map[string]any) error {
	u, _ := args["url"].(string)
	_, sum := args["sha256"]
	if !strings.HasPrefix(u, "https://") && !(strings.HasPrefix(u, "http://") && sum) {
		return errors.New("url: https, or http with the SHA-256 of the APK")
	}
	return nil
}

// Commands are every push message of the agent (hmdm-android 6.40 with the patch of android/agent).
var Commands = []*Command{
	{Name: "sync", Group: "Device", Title: "Sync the configuration", Push: "configUpdated",
		Hint: "The agent loads its configuration now: the presets apply, the device info (model, battery, ...) is reported. " +
			"Headwind MDM sends it by itself after a preset change."},
	{Name: "reboot", Group: "Device", Title: "Reboot", Push: "reboot", Danger: true,
		Hint: "DevicePolicyManager.reboot: the device restarts, adb and the session of MCloud drop for a minute. " +
			"Refused during a phone call."},
	{Name: "run-command", Group: "Device", Title: "Run a shell command", Push: "runCommand", Danger: true,
		Params: []Param{{Key: "command", Title: "command", Type: "text", Required: true, Default: "id; getprop ro.build.version.release",
			Hint: "sh -c <command> as the app of the agent (its uid, not the adb shell: no pm, am, settings put of the system)"}},
		Hint: "Runs sh -c as the agent and writes the output (3000 characters at most) into the device log. The agent is an " +
			"app: what an app may do in a shell only (getprop, ls of its own files, ping); adb shell commands are not available."},
	{Name: "run-app", Group: "Apps", Title: "Run an app", Push: "runApp",
		Params: []Param{pkgParam, {Key: "action", Title: "action", Type: "action", Hint: "optional, replaces the action of the launcher intent"}, dataParam, extraParam},
		Hint:   "Starts the launcher activity of the package (like a tap on its icon), with an optional action, data and extras."},
	{Name: "clear-app-data", Group: "Apps", Title: "Clear the data of an app", Push: "clearAppData", Danger: true,
		Params: []Param{pkgParam},
		Hint:   "DevicePolicyManager.clearApplicationUserData (Android 9+): like adb shell pm clear, without adb; the result is in the device log."},
	{Name: "uninstall-app", Group: "Apps", Title: "Uninstall an app", Push: "uninstallApp", Danger: true,
		Params: []Param{pkgParam},
		Hint:   "Silent uninstall by the device owner, no prompt. System apps cannot be uninstalled."},
	{Name: "grant-permissions", Group: "Apps", Title: "Grant the runtime permissions of apps", Push: "grantPermissions",
		Params: []Param{{Key: "pkg", Title: "packages", Type: "packages", Required: true, Default: "com.android.chrome",
			Hint: "comma separated"}, {Key: "mode", Title: "mode", Type: "select", Options: []string{"grant", "default"}}},
		Hint: "grant: every runtime permission the app requests (camera, location, ...) is granted by the device policy, the " +
			"user and the tests cannot revoke it. default: the permissions go back to the user (their state stays). Like adb install -g, after the install."},
	{Name: "intent", Group: "Intents", Title: "Open a screen (activity intent)", Push: "intent",
		Params: []Param{{Key: "action", Title: "action", Type: "action", Required: true, Default: "android.settings.WIFI_SETTINGS",
			Hint: "e.g. android.settings.SETTINGS, android.settings.DATE_SETTINGS, android.intent.action.VIEW (with data)"}, dataParam, extraParam},
		Hint: "Starts an activity by its action (a new task): a settings screen, a URL in the browser (android.intent.action.VIEW + data)."},
	{Name: "broadcast", Group: "Intents", Title: "Send a broadcast", Push: "broadcast",
		Params: []Param{actionParam, {Key: "pkg", Title: "package", Type: "package", Hint: "optional: only this app receives it"}, dataParam, extraParam},
		Hint:   "Sends a broadcast intent as the agent: a test helper app may react to it. Protected system broadcasts are refused by Android."},
	{Name: "delete-file", Group: "Files", Title: "Delete a file", Push: "deleteFile", Danger: true,
		Params: []Param{pathParam},
		Hint:   "Deletes a file of the shared storage (/sdcard/<path>)."},
	{Name: "delete-dir", Group: "Files", Title: "Delete a directory", Push: "deleteDir", Danger: true,
		Params: []Param{pathParam},
		Hint:   "Deletes a directory of the shared storage with its content (/sdcard/<path>)."},
	{Name: "purge-dir", Group: "Files", Title: "Empty a directory", Push: "purgeDir", Danger: true,
		Params: []Param{pathParam, {Key: "recursive", Title: "with the subdirectories", Type: "bool"}},
		Hint:   "Deletes the files of a directory of the shared storage, the subdirectories too when checked; the directory stays."},
	{Name: "clear-downloads", Group: "Files", Title: "Clear the downloads of the agent", Push: "clearDownloadHistory",
		Hint: "Deletes the files the agent downloaded (APKs, files of the configuration) and their history."},
	{Name: "exit-kiosk", Group: "Kiosk", Title: "Exit the kiosk mode", Push: "exitKiosk",
		Hint: "Leaves the kiosk mode until the next configuration. The farm configuration has no kiosk: the agent logs " +
			"\"Exit kiosk by admin command\" and nothing changes on the screen."},
	{Name: "permissive-mode", Group: "Kiosk", Title: "Permissive mode", Push: "permissiveMode",
		Hint: "Stops the agent from hiding the apps outside of the configuration. The farm configuration is permissive already: " +
			"no effect (the agent logs only that it got it)."},
	{Name: "admin-panel", Group: "Kiosk", Title: "Open the admin screen of the agent", Push: "adminPanel", Danger: true,
		Hint: "Opens the admin screen of the agent on the device WITHOUT its password (checked on Android 12): whoever sees " +
			"the screen (the session of MCloud) can change the server and the device ID, clear the restrictions, reset the " +
			"permissions. Close it with Back. adb cannot open it (the activity is not exported)."},
	{Name: "bugreport", Group: "Device", Title: "Take a bug report", Push: "mcloudBugreport", Agent: PolicyAgent,
		Hint: "DevicePolicyManager.requestBugreport: Android builds a bug report (a few minutes) and asks in a " +
			"notification to share it with the admin: tap Share in the session of MCloud. The agent saves it and the " +
			"device log shows the path for adb pull (/sdcard/Android/data/" + AgentPackage + "/files/bugreports/)."},
	{Name: "install-app", Group: "Apps", Title: "Install an app from a URL", Push: "mcloudInstall", Danger: true, Agent: PolicyAgent,
		Params: []Param{{Key: "url", Title: "APK URL", Type: "uri", Required: true, Hint: "https://.../app.apk"},
			{Key: "sha256", Title: "SHA-256 of the APK", Type: "sha256", Hint: "optional with https, required with http"}},
		check: checkInstall,
		Hint: "The agent downloads the APK and installs it silently (the device owner: no prompt, an update keeps the " +
			"data); the device log tells the result. 1 GB at most. The agent itself is updated by mcloud-agent only."},
	{Name: "app-config", Group: "Apps", Title: "Set the managed configuration of an app", Push: "mcloudAppConfig", Agent: PolicyAgent,
		Params: []Param{pkgParam, {Key: "config", Title: "configuration", Type: "json",
			Hint: `{"server": "https://test.example.com", "debug": true, "retries": 3}; empty: removed`}},
		Hint: "setApplicationRestrictions: the managed configuration (app restrictions) an enterprise app reads at its " +
			"start, e.g. its server for the tests. Strings, integers, booleans, string lists and objects."},
	{Name: "uninstall-block", Group: "Apps", Title: "Block the uninstall of apps", Push: "mcloudUninstallBlock", Agent: PolicyAgent,
		Params: []Param{pkgsParam, {Key: "mode", Title: "mode", Type: "select", Options: []string{"block", "allow"}}},
		Hint:   "setUninstallBlocked: neither the user nor adb uninstall can remove the apps (the helpers of the farm, the keyboard of the tests). allow: back."},
	{Name: "hide-app", Group: "Apps", Title: "Hide or show apps", Push: "mcloudHideApp", Danger: true, Agent: PolicyAgent,
		Params: []Param{pkgsParam, {Key: "mode", Title: "mode", Type: "select", Options: []string{"hide", "show"}}},
		check:  checkHide,
		Hint: "setApplicationHidden: a hidden app is like uninstalled (no icon, no start, no updates) but keeps its " +
			"data; show brings it back. The presets Hide Google Play and No alerts hide theirs at every sync."},
	{Name: "ca-cert", Group: "Network", Title: "CA certificate (user store)", Push: "mcloudCaCert", Agent: PolicyAgent,
		Params: []Param{{Key: "mode", Title: "mode", Type: "select", Options: []string{"install", "remove", "remove-all"}},
			{Key: "pem", Title: "certificate", Type: "pem", Hint: "-----BEGIN CERTIFICATE----- ... (not for remove-all)"}},
		check: checkCA,
		Hint: "installCaCert: a CA of the user store without a prompt, e.g. the CA of mitmproxy for the proxy preset. " +
			"Apps trust user CAs only when they allow it (network_security_config, debug builds); Chrome does. The " +
			"agent never trusts them. remove-all: every user CA."},
	{Name: "wifi", Group: "Network", Title: "Add or forget a Wi-Fi network", Push: "mcloudWifi", Danger: true, Agent: PolicyAgent,
		Params: []Param{{Key: "mode", Title: "mode", Type: "select", Options: []string{"add", "forget"}},
			{Key: "ssid", Title: "SSID", Type: "text", Required: true},
			{Key: "security", Title: "security", Type: "select", Options: []string{"wpa2", "wpa3", "open"}},
			{Key: "password", Title: "password", Type: "secret", Hint: "never stored: not in the history nor in a set"},
			{Key: "hidden", Title: "hidden network", Type: "bool"}},
		check: checkWifi,
		Hint: "WifiManager.addNetwork of the device owner: the network is added and the device connects to it (a " +
			"wrong password leaves it without Wi-Fi and MDM until mcloud-agent recovers it over USB). forget: the " +
			"networks the agent may remove (its own ones). wifi-locked does not stop the agent."},
	{Name: "apn", Group: "Network", Title: "Set or clear an APN", Push: "mcloudApn", Danger: true, Agent: PolicyAgent,
		Params: []Param{{Key: "mode", Title: "mode", Type: "select", Options: []string{"set", "clear"}},
			{Key: "apn", Title: "APN", Type: "text", Hint: "e.g. internet"},
			{Key: "name", Title: "name", Type: "text", Hint: "optional: the APN"},
			{Key: "operator", Title: "operator (MCC+MNC)", Type: "text", Hint: "e.g. 26201; empty: the operator of the SIM"},
			{Key: "user", Title: "user", Type: "text"},
			{Key: "password", Title: "password", Type: "secret", Hint: "never stored"}},
		check: checkAPN,
		Hint: "addOverrideApn (Android 9+): the mobile data of the SIM use this APN only (a test SIM of a private " +
			"network). clear: the APNs of the operator again."},
	{Name: "release", Group: "MDM", Title: "Release the device (remove MDM)", Push: releasePush, Danger: true,
		Hint: "The agent gives up the device owner: every restriction goes away, no factory reset. The agent stays " +
			"as a regular app (adb uninstall " + AgentPackage + "); Delete removes the device from the server. " +
			"Without the server: android/release.sh on the host of the device (the secret of the server is the token). " +
			"adb alone cannot remove the device owner."},
	{Name: "wipe", Group: "MDM", Title: "Wipe the device (factory reset without FRP)", Push: wipePush, Danger: true,
		Agent: FRPAgent, Confirm: "WIPE",
		Params: []Param{{Key: "external", Title: "erase the external storage (SD card) too", Type: "bool"}},
		Hint: "wipeData (wipeDevice on Android 14+) with WIPE_RESET_PROTECTION_DATA: the device is erased and comes " +
			"back to its Setup Wizard without asking for the Google account it had (no FRP). It leaves MDM and adb " +
			"is off: someone on site passes the Setup Wizard (no account), turns USB debugging on and the host " +
			"enrolls it again (./zebrunner.sh mdm enroll); its presets stay on the server. Samsung's Reactivation " +
			"Lock (a Samsung account) still asks."},
	{Name: "raw", Group: "MDM", Title: "Any push message", Push: "",
		Params: []Param{{Key: "type", Title: "message type", Type: "text", Required: true, Default: "configUpdated"},
			{Key: "payload", Title: "payload", Type: "json"}},
		Hint: "A push message of any type with a JSON payload: the types above, the ones of the plugins of the agent " +
			"(com.hmdm.push.<type> broadcasts to the apps)."},
}

// command is the command of the name, nil if there is none.
func command(name string) *Command {
	for _, c := range Commands {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Sent is a command sent to a device.
type Sent struct {
	At      string `json:"at"`
	Serial  string `json:"serial"`
	Name    string `json:"name"`
	Push    string `json:"push"`
	Payload string `json:"payload,omitempty"`
	Error   string `json:"error,omitempty"`
}

func validPath(p string) bool {
	p = strings.Trim(strings.TrimSpace(p), "/")
	if p == "" || strings.ContainsAny(p, "\x00\n") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return false
		}
	}
	return true
}

// payload builds the JSON payload of the command from the arguments of the UI
func (c *Command) payload(args map[string]string) (string, string, error) {
	push := c.Push
	if c.Confirm != "" && strings.TrimSpace(args["confirm"]) != c.Confirm {
		return "", "", fmt.Errorf("%s: type %s to confirm", c.Title, c.Confirm)
	}
	out := map[string]any{}
	for _, p := range c.Params {
		v := strings.TrimSpace(args[p.Key])
		if v == "" {
			if p.Required {
				return "", "", fmt.Errorf("%s is required", p.Title)
			}
			continue
		}
		switch p.Type {
		case "package":
			if !packagePattern.MatchString(v) {
				return "", "", fmt.Errorf("invalid package %q", v)
			}
			if v == AgentPackage && c.Push != "runApp" && c.Push != "broadcast" {
				return "", "", errors.New("the agent itself: use Release")
			}
			out[p.Key] = v
		case "packages":
			var list []string
			for _, x := range strings.Split(v, ",") {
				if x = strings.TrimSpace(x); x == "" {
					continue
				}
				if !packagePattern.MatchString(x) {
					return "", "", fmt.Errorf("invalid package %q", x)
				}
				list = append(list, x)
			}
			if len(list) == 0 {
				return "", "", fmt.Errorf("%s is required", p.Title)
			}
			out[p.Key] = list
		case "path":
			if !validPath(v) {
				return "", "", fmt.Errorf("invalid path %q: relative to the shared storage, no ..", v)
			}
			out[p.Key] = strings.Trim(v, "/")
		case "action":
			if !actionPattern.MatchString(v) {
				return "", "", fmt.Errorf("invalid action %q", v)
			}
			out[p.Key] = v
		case "bool":
			if v == "1" || v == "true" {
				out[p.Key] = "1"
			}
		case "select":
			found := false
			for _, o := range p.Options {
				found = found || o == v
			}
			if !found {
				return "", "", fmt.Errorf("%s: one of %s", p.Title, strings.Join(p.Options, ", "))
			}
			out[p.Key] = v
		case "secret":
			if strings.ContainsAny(v, "\x00\n") {
				return "", "", fmt.Errorf("invalid %s", p.Title)
			}
			out[p.Key] = args[p.Key]
		case "pem":
			der, err := certificate(v)
			if err != nil {
				return "", "", fmt.Errorf("%s: %w", p.Title, err)
			}
			out[p.Key] = base64.StdEncoding.EncodeToString(der)
		case "sha256":
			v = strings.ToLower(v)
			if !sha256Hex.MatchString(v) {
				return "", "", fmt.Errorf("%s: 64 hex digits", p.Title)
			}
			out[p.Key] = v
		case "json":
			var obj map[string]any
			if err := json.Unmarshal([]byte(v), &obj); err != nil {
				return "", "", fmt.Errorf("%s: a JSON object: %w", p.Title, err)
			}
			out[p.Key] = obj
		default:
			if strings.ContainsRune(v, 0) {
				return "", "", fmt.Errorf("invalid %s", p.Title)
			}
			out[p.Key] = v
		}
	}
	// any push message: its type and payload are the arguments
	if c.Name == "raw" {
		push, _ = out["type"].(string)
		if !pushPattern.MatchString(push) {
			return "", "", fmt.Errorf("invalid message type %q", push)
		}
		if push == releasePush {
			return "", "", errors.New("use the command Release")
		}
		if push == wipePush {
			return "", "", errors.New("use the command Wipe the device")
		}
		if obj, ok := out["payload"]; ok {
			data, _ := json.Marshal(obj)
			return push, string(data), nil
		}
		return push, "", nil
	}
	if c.check != nil {
		if err := c.check(out); err != nil {
			return "", "", err
		}
	}
	if len(out) == 0 {
		return push, "", nil
	}
	data, err := json.Marshal(out)
	return push, string(data), err
}

// certificate is the DER of a PEM certificate (or of its base64)
func certificate(text string) ([]byte, error) {
	der := []byte(nil)
	if block, _ := pem.Decode([]byte(text)); block != nil {
		der = block.Bytes
	} else if b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(text), "")); err == nil {
		der = b
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		return nil, errors.New("not a PEM certificate")
	}
	return der, nil
}

// redacted is the payload of the history: the secrets of the command hidden
func (c *Command) redacted(payload string) string {
	var obj map[string]any
	if payload == "" || json.Unmarshal([]byte(payload), &obj) != nil {
		return payload
	}
	hidden := false
	for _, p := range c.Params {
		if _, ok := obj[p.Key]; ok && p.Type == "secret" {
			obj[p.Key] = "***"
			hidden = true
		}
	}
	if !hidden {
		return payload
	}
	data, _ := json.Marshal(obj)
	return string(data)
}

// Send sends the command with its arguments to the agent of the device.
func (m *Manager) Send(serial, name string, args map[string]string) error {
	c := command(name)
	if c == nil {
		return fmt.Errorf("no command %q", name)
	}
	push, payload, err := c.payload(args)
	if err != nil {
		return err
	}
	dev, err := m.HW.Device(serial)
	if err != nil {
		return err
	}
	if dev == nil {
		return fmt.Errorf("%s is not an Android device of the server", serial)
	}
	if have := dev.AppVersion(AgentPackage); c.Agent != "" && !AgentAtLeast(have, c.Agent) {
		return fmt.Errorf("%s needs the agent %s-mcloud+, the device has %s: update it (./zebrunner.sh mdm enroll)",
			c.Title, c.Agent, have)
	}
	err = m.HW.Push(serial, push, payload)
	sent := Sent{At: m.now().UTC().Format(time.RFC3339), Serial: serial, Name: name, Push: push, Payload: c.redacted(payload)}
	if err != nil {
		sent.Error = err.Error()
	}
	m.mu.Lock()
	m.history = append([]Sent{sent}, m.history...)
	if len(m.history) > 300 {
		m.history = m.history[:300]
	}
	m.mu.Unlock()
	return err
}

// History are the commands sent, the newest first.
func (m *Manager) History() []Sent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Sent{}, m.history...)
}

// Log is the device log of the agent (the newest first): what it did with the commands and the configuration.
func (m *Manager) Log(serial string, limit int) ([]headwind.LogRecord, error) {
	if !ValidSerial(serial) {
		return nil, fmt.Errorf("invalid serial %q", serial)
	}
	return m.HW.DeviceLog(serial, limit)
}
