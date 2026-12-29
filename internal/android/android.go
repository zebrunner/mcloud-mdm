// Package android manages the Android devices through Headwind MDM: the agent of android/agent is the device owner,
// every device has its own configuration "mcloud-<serial>" (its presets), the commands are push messages.
package android

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zebrunner/mcloud-mdm/internal/agentauth"
	"github.com/zebrunner/mcloud-mdm/internal/headwind"
)

// Agent is the package and the admin receiver of the agent.
const (
	AgentPackage   = "com.hmdm.launcher"
	AgentAdmin     = AgentPackage + "/.AdminReceiver"
	SetupURI       = "content://" + AgentPackage + ".mcloud"
	configPrefix   = "mcloud-"
	releasePush    = "mcloudRelease"
	wipePush       = "mcloudWipe"
	baseConfigName = "Common - Minimal"
)

// serialPattern: the adb serials (USB) and ip:port of adb over Wi-Fi are not device IDs of the agent
var serialPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{4,64}$`)

// Preset is a policy of the configuration of a device: user restrictions of Android, fields of Headwind MDM and
// settings of the agent (the applicationSettings of AgentPackage in the configuration).
type Preset struct {
	Name         string         `json:"name"`
	Title        string         `json:"title"`
	Hint         string         `json:"hint"`
	Restrictions []string       `json:"restrictions,omitempty"`
	On           map[string]any `json:"-"`
	Off          map[string]any `json:"-"`
	// Settings are the settings of the agent when the preset is on, SettingsOff when it is off: "{<param>}" is the
	// value of the parameter, "{today}" the day the preset is turned on (MM-DD)
	Settings    map[string]string `json:"-"`
	SettingsOff map[string]string `json:"-"`
	// Params are the parameters of the preset the admin UI asks for (Param of the commands)
	Params []string `json:"params,omitempty"`
	// ParamHints describe the parameters (their placeholders in the admin UI)
	ParamHints map[string]string `json:"param_hints,omitempty"`
	// Agent is the oldest agent that applies the preset (its settings): an older one is refused
	Agent string `json:"agent,omitempty"`
}

// PolicyAgent is the first agent with the policies and the commands of mcloud-mdm (the settings "mcloud.*").
const PolicyAgent = "6.40.3"

// SecureAgent is the first agent with the settings of WRITE_SECURE_SETTINGS (SecurePermission, granted by adb at
// the enrollment: pm grant): the battery limit of Samsung, the power menu guard.
const (
	SecureAgent      = "6.40.4"
	SecurePermission = "android.permission.WRITE_SECURE_SETTINGS"
)

// FRPAgent is the first agent with the factory reset protection policy and the wipe without it.
const FRPAgent = "6.40.6"

// Presets of the Android devices, checked on a Pixel 3 XL (Android 12) and an Android 16 emulator.
// DISALLOW_DEBUGGING_FEATURES, DISALLOW_INSTALL_APPS and DISALLOW_UNINSTALL_APPS are never offered: they break adb
// and the farm. The agent always sets DISALLOW_SAFE_BOOT itself: safe mode would stop it.
var Presets = []*Preset{
	{
		Name: "swupdate-postpone", Title: "Postpone system updates (30 days)",
		Hint: "SystemUpdatePolicy postpone: Android does not install an OTA update for 30 days after it is found " +
			"(then the user may install it). Security updates of the Play system are not affected.",
		On: map[string]any{"systemUpdateType": 3}, Off: map[string]any{"systemUpdateType": 0},
	},
	{
		Name: "swupdate-freeze", Title: "Freeze system updates (90 days a year)",
		Hint: "A freeze period of SystemUpdatePolicy: no OTA update at all for 90 days from the day the preset is " +
			"turned on, again every year on the same days (with Postpone: 30 more days after the freeze). Android " +
			"allows 90 days at most and 60 days between two freeze periods: turned on again too early it is refused " +
			"(the device log tells it). Without Postpone the policy outside of the freeze is postpone too.",
		Settings: map[string]string{"mcloud.freeze": "{today}"}, SettingsOff: map[string]string{"mcloud.freeze": "0"},
		Agent: PolicyAgent,
	},
	{
		Name: "playstore-off", Title: "Hide Google Play (freezes the app versions)",
		Hint: "The Play Store app is hidden (setApplicationHidden): it updates no app (Chrome, WebView, the apps under " +
			"test keep their versions) and nobody opens it. Google Play services keep working. Do not use it when " +
			"tests install apps from Google Play.",
		Settings: map[string]string{"mcloud.hidePlayStore": "1"}, SettingsOff: map[string]string{"mcloud.hidePlayStore": "0"},
		Agent: PolicyAgent,
	},
	{
		Name: "screen-on", Title: "Keep the screen on while charging",
		Hint: "Stay awake (STAY_ON_WHILE_PLUGGED_IN, any charger): the screen never turns off while the device " +
			"is plugged in, like the developer option. Off: the screen turns off by its timeout again.",
		Settings: map[string]string{"mcloud.stayOn": "1"}, SettingsOff: map[string]string{"mcloud.stayOn": "0"},
		Agent: PolicyAgent,
	},
	{
		Name: "keyguard-off", Title: "Skip the lock screen",
		Hint: "setKeyguardDisabled: the device opens without a swipe after the screen turns on or a reboot. Only " +
			"without a PIN or a password (Android keeps a secure lock screen: the device log tells it).",
		Settings: map[string]string{"mcloud.keyguardOff": "1"}, SettingsOff: map[string]string{"mcloud.keyguardOff": "0"},
		Agent: PolicyAgent,
	},
	{
		Name: "lockscreen-info", Title: "Show the name of the device on the lock screen",
		Hint: "setDeviceOwnerLockScreenInfo: a text on the lock screen, e.g. the name of the device and its " +
			"location for the people of the lab. %DESCRIPTION% is the name of the device, %NUMBER% its serial " +
			"(Headwind MDM fills them in). Not shown with Skip the lock screen.",
		Params:     []string{"text"},
		ParamHints: map[string]string{"text": "text (empty: " + defaultLockText + ")"},
		Settings:   map[string]string{"mcloud.lockInfo": "{text}"}, SettingsOff: map[string]string{"mcloud.lockInfo": "0"},
		Agent: PolicyAgent,
	},
	{
		Name: "muted", Title: "Mute the device",
		Hint: "DISALLOW_UNMUTE_DEVICE (disallow_unmute_device): Android mutes the device and nobody unmutes it: no ring, " +
			"no sound of the tests in the lab. Do not use it when tests check the audio.",
		Restrictions: []string{"disallow_unmute_device"},
	},
	{
		Name: "calls-sms-off", Title: "Forbid calls and SMS",
		Hint: "DISALLOW_OUTGOING_CALLS and DISALLOW_SMS (no_outgoing_calls, no_sms): a test cannot call or text from " +
			"the SIM of the device (costs, premium numbers). Emergency calls stay possible.",
		Restrictions: []string{"no_outgoing_calls", "no_sms"},
	},
	{
		Name: "airplane-locked", Title: "Forbid the airplane mode",
		Hint: "DISALLOW_AIRPLANE_MODE (no_airplane_mode, Android 9+): a test cannot cut the device off its network " +
			"(and MDM, and the session of MCloud over Wi-Fi).",
		Restrictions: []string{"no_airplane_mode"},
	},
	{
		Name: "crash-dialogs-off", Title: "Hide the crash dialogs",
		Hint: "DISALLOW_SYSTEM_ERROR_DIALOGS (no_system_error_dialogs, Android 9+): \"App keeps stopping\" and \"App " +
			"isn't responding\" dialogs no longer block the next tests; the app is closed as if the user chose it. " +
			"Do not use it when tests check those dialogs.",
		Restrictions: []string{"no_system_error_dialogs"},
	},
	{
		Name: "alerts-off", Title: "Hide emergency and operator alerts",
		Hint: "Hides the app of the cell broadcasts (emergency, presidential, amber alerts and the messages of the " +
			"operator: their full screen popups and sounds break the tests) and locks their settings " +
			"(no_config_cell_broadcasts). Only for the devices of a lab: nobody sees an alert on them.",
		Restrictions: []string{"no_config_cell_broadcasts"},
		Settings:     map[string]string{"mcloud.hideAlerts": "1"}, SettingsOff: map[string]string{"mcloud.hideAlerts": "0"},
		Agent: PolicyAgent,
	},
	{
		Name: "datetime-auto", Title: "Network time and time zone, locked",
		Hint: "Turns the automatic date, time and time zone on and locks them (no_config_date_time): a test that " +
			"changed the clock cannot leave the device with a wrong date (TLS errors, expired certificates). Do " +
			"not use it when tests change the date.",
		Restrictions: []string{"no_config_date_time"},
		Settings:     map[string]string{"mcloud.autoTime": "1"}, SettingsOff: map[string]string{"mcloud.autoTime": "0"},
		Agent: PolicyAgent,
	},
	{
		Name: "proxy", Title: "Global HTTP proxy",
		Hint: "setRecommendedGlobalProxy: the browsers and most apps send their HTTP(S) through host:port (e.g. " +
			"mitmproxy or Charles to record the traffic of the tests; install its CA with the command CA " +
			"certificate). Apps may ignore it. The agent reaches its server directly (6.40.3-mcloud+; an older one " +
			"would lose MDM with a proxy that is down). Off: no proxy.",
		Params:     []string{"proxy"},
		ParamHints: map[string]string{"proxy": "host:port"},
		Settings:   map[string]string{"proxy": "{proxy}"}, SettingsOff: map[string]string{"proxy": "0"},
		Agent: PolicyAgent,
	},
	{
		Name: "private-dns", Title: "Private DNS (DNS over TLS)",
		Hint: "setGlobalPrivateDnsModeSpecifiedHost (Android 10+): every DNS query of the device goes to the host " +
			"over TLS, e.g. a DNS of the lab that blocks ads or resolves test hosts. The device checks the host " +
			"first and refuses one that does not serve DNS over TLS (the device log tells it). Off: automatic.",
		Params:     []string{"host"},
		ParamHints: map[string]string{"host": "DNS over TLS host"},
		Settings:   map[string]string{"mcloud.privateDns": "{host}"}, SettingsOff: map[string]string{"mcloud.privateDns": "auto"},
		Agent: PolicyAgent,
	},
	{
		Name: "battery-limit", Title: "Samsung: stop charging at 80%",
		Hint: "The battery protection Maximum of Samsung (One UI 6+, Settings > Battery): charging stops at 80%: a " +
			"phone always on its charger keeps its battery (swelling). The agent writes protect_battery " +
			"(WRITE_SECURE_SETTINGS of the enrollment: enroll the devices again after the update of the agent). " +
			"Off: the protection the device had before. No effect on other makers (the device log tells it).",
		Settings: map[string]string{"mcloud.batteryLimit": "1"}, SettingsOff: map[string]string{"mcloud.batteryLimit": "0"},
		Agent: SecureAgent,
	},
	{
		Name: "power-menu-off", Title: "Close the power menu",
		Hint: "Nobody powers a device off through its screen (a session of MCloud, a test): an accessibility service of " +
			"the agent closes the power menu (the side button, the quick panel) as soon as it opens; Restart is in it " +
			"too: use the command Reboot. A Samsung does not start again by itself on its charger (Knox only). adb " +
			"reboot -p still works. An accessibility service is enabled: some apps (banking) refuse to run with one. " +
			"Needs WRITE_SECURE_SETTINGS of the enrollment.",
		Settings: map[string]string{"mcloud.powerGuard": "1"}, SettingsOff: map[string]string{"mcloud.powerGuard": "0"},
		Agent: SecureAgent,
	},
	{
		Name: "bluetooth-off", Title: "Forbid Bluetooth",
		Hint: "The agent turns Bluetooth off, DISALLOW_BLUETOOTH (no_bluetooth) locks it: the toggle is gray. " +
			"Removing the preset unlocks it, Bluetooth stays off.",
		Restrictions: []string{"no_bluetooth"},
		On:           map[string]any{"bluetooth": false}, Off: map[string]any{"bluetooth": nil},
	},
	{
		Name: "erase-off", Title: "Forbid factory reset",
		Hint: "DISALLOW_FACTORY_RESET (no_factory_reset): Settings cannot erase the device. The recovery mode still " +
			"can: frp-off and frp-accounts decide what the device asks for then.",
		Restrictions: []string{"no_factory_reset"},
	},
	{
		Name: "frp-off", Title: "Skip the account check after a factory reset (FRP)",
		Hint: "setFactoryResetProtectionPolicy with FRP disabled (Android 11+): a device reset in the recovery mode " +
			"asks for no account in its Setup Wizard. Below Android 11 the device log tells it is not supported. " +
			"Samsung's Reactivation Lock (a Samsung account) is separate. It wins over the farm accounts. Off: the " +
			"policy is cleared, the account of the device unlocks it again.",
		Settings: map[string]string{"mcloud.frpOff": "1"}, SettingsOff: map[string]string{"mcloud.frpOff": "0"},
		Agent: FRPAgent,
	},
	{
		Name: "frp-accounts", Title: "Only the farm accounts unlock a reset device (FRP)",
		Hint: "setFactoryResetProtectionPolicy with the Google accounts of the farm (Android 11+): after a reset in " +
			"the recovery mode one of them unlocks the device, not the account a tester signed in with. The IDs " +
			"of the accounts (People API, people/<ID>), empty: MDM_ANDROID_FRP_ACCOUNTS. Below Android 11 the " +
			"device log tells it is not supported. Off: the policy is cleared.",
		Params:     []string{"accounts"},
		ParamHints: map[string]string{"accounts": "Google account IDs, comma separated (empty: MDM_ANDROID_FRP_ACCOUNTS)"},
		Settings:   map[string]string{"mcloud.frpAccounts": "{accounts}"}, SettingsOff: map[string]string{"mcloud.frpAccounts": "0"},
		Agent: FRPAgent,
	},
	{
		Name: "wifi-locked", Title: "Lock the Wi-Fi networks",
		Hint: "DISALLOW_CONFIG_WIFI (no_config_wifi): the user cannot add, change or forget networks; the device " +
			"stays on the networks it knows.",
		Restrictions: []string{"no_config_wifi"},
	},
	{
		Name: "accounts-off", Title: "Forbid adding accounts",
		Hint: "DISALLOW_MODIFY_ACCOUNTS (no_modify_accounts): no Google or other account can be added or removed. " +
			"Do not use it when tests sign in to Google.",
		Restrictions: []string{"no_modify_accounts"},
	},
	{
		Name: "users-off", Title: "Forbid new users and guests",
		Hint:         "DISALLOW_ADD_USER (no_add_user): no new user or guest; a test cannot leave the device in another user.",
		Restrictions: []string{"no_add_user"},
	},
}

// defaultLockText is the text of lockscreen-info without a parameter: Headwind MDM fills the name and the serial in
const defaultLockText = "%DESCRIPTION% (%NUMBER%)"

// preset is the preset of the name, nil if there is none.
func preset(name string) *Preset {
	for _, p := range Presets {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// Manager is the Android part of mcloud-mdm.
type Manager struct {
	HW *headwind.Client
	// PublicURL is the URL of Headwind MDM the agents reach, Secret its shared secret (SHARED_SECRET)
	PublicURL string
	Secret    string
	// MQTTPort is the MQTT port of the agents (TLS for an https PublicURL), CA the DER of a private CA they install
	MQTTPort int
	CA       []byte
	// Pins are the TLS pins of PublicURL for the agents (HMDM_TLS_PIN, comma separated), empty: none
	Pins string
	// FRPAccounts are the Google account IDs of the farm (MDM_ANDROID_FRP_ACCOUNTS, comma separated): the accounts
	// of frp-accounts without its parameter
	FRPAccounts string
	// Keys are the secrets of the agents: their own ones (MDM_ANDROID_DEVICE_KEY) and the shared one (Secret);
	// Agents remembers how each agent authenticated, Known caches the devices of Headwind MDM (nil: not used)
	Keys   *agentauth.Keys
	Agents *agentauth.Registry
	Known  *agentauth.Known
	Now    func() time.Time

	mu sync.Mutex
	// changed is the time of the last preset change of a device: applied once the device synchronized after it
	changed map[string]time.Time
	// history is the last commands sent, the newest first (memory only: the device log has the results)
	history []Sent
	// settings caches the settings of the agent in the configurations by their ID: the search of Headwind MDM
	// has none, a configuration read by its ID has them
	settings map[int]cachedSettings
}

type cachedSettings struct {
	values map[string]string
	at     time.Time
}

// settingsTTL: the settings of the agent are read again after it (an admin of Headwind MDM may change them)
const settingsTTL = 2 * time.Minute

// Setup is what a device host needs to enroll a device over adb. The secret is the token of the agent too: whoever
// has it may set the agent up again or release the device over adb, so only the hosts (MDM_ENROLL_TOKEN) get it.
// The forms with the shared secret (Secret, Configure, Release, Staged) are for the agents before 6.40.2-mcloud and
// only while MDM_ANDROID_SHARED_SECRET_ALLOWED is true and the agent of the device never used its own secret; the
// ones of the device secret (the agents that list the feature "device") with MDM_ANDROID_DEVICE_KEY only. The node
// gets the argument forms (Configure, Release, ConfigureDevice, ReleaseDevice, ADB: a secret in the command line of
// the device) with MDM_ANDROID_LEGACY_SETUP=true only.
type Setup struct {
	Serial       string   `json:"serial"`
	BaseURL      string   `json:"base_url"`
	Secret       string   `json:"secret,omitempty"`
	DeviceSecret string   `json:"device_secret,omitempty"`
	AgentURL     string   `json:"agent_url,omitempty"`
	ADB          []string `json:"adb"`
	Configure    string   `json:"configure,omitempty"`
	Release      string   `json:"release,omitempty"`
	// ConfigureDevice and ReleaseDevice are the argument forms with the device secret (Android 8 has no content write)
	ConfigureDevice string `json:"configure_device,omitempty"`
	ReleaseDevice   string `json:"release_device,omitempty"`
	// Staged is the setup of the staged form of the agent (its features: staged, Android 9+): written to the
	// provider by content write on stdin, then a call without arguments: the secret is in no command line
	Staged *Staged `json:"staged,omitempty"`
	// StagedDevice is the staged setup with the device secret (the agents with the feature "device")
	StagedDevice *Staged `json:"staged_device,omitempty"`
	// New: the device was not a device of the server (the default set of the admin UI applies)
	New bool `json:"new"`
}

// FeatureDevice is the feature of the status of an agent that takes a device secret (6.40.2-mcloud+).
const FeatureDevice = "device"

// sharedAllowed: the setups may carry the shared secret
func (m *Manager) sharedAllowed() bool {
	return m.Keys == nil || m.Keys.SharedAllowed
}

// sharedFor: the setup and the release of the device may carry the shared secret: it is allowed, and the agent of the
// device never used its own secret (the gateway and the MQTT proxy refuse the shared secret for it then, its token is
// its own secret): the shared secret goes to no node for a device that no longer has it
func (m *Manager) sharedFor(serial string) bool {
	return m.sharedAllowed() && (m.Agents == nil || !m.Agents.Migrated(serial))
}

// ReleaseCommand is the adb shell command that releases the device without the server (the token is the shared
// secret), empty when the shared secret is not allowed for the device.
func (m *Manager) ReleaseCommand(serial string) string {
	if !ValidSerial(serial) || !m.sharedFor(serial) {
		return ""
	}
	return fmt.Sprintf("content call --uri %s --method release --extra token:s:%s", SetupURI, m.Secret)
}

// tokens are the extras of the tokens an agent of the device may have: its secret, the shared one (while allowed for
// the device), its secret under the previous key (a rotation)
func (m *Manager) tokens(serial string) (token, legacy, previous string) {
	token = m.Keys.Secret(serial)
	if m.sharedFor(serial) {
		legacy = m.Secret
	}
	return token, legacy, m.Keys.PreviousSecret(serial)
}

// ReleaseCommandDevice is the release command of an agent with the feature "device", empty without
// MDM_ANDROID_DEVICE_KEY.
func (m *Manager) ReleaseCommandDevice(serial string) string {
	if !m.Keys.Enabled() || !ValidSerial(serial) {
		return ""
	}
	token, legacy, previous := m.tokens(serial)
	cmd := fmt.Sprintf("content call --uri %s --method release --extra token:s:%s", SetupURI, token)
	if legacy != "" {
		cmd += " --extra legacyToken:s:" + legacy
	}
	if previous != "" {
		cmd += " --extra previousToken:s:" + previous
	}
	return cmd
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// farm makes a configuration safe for a device farm: the system launcher stays, the agent does not grant
// permissions to the apps nor installs apps of its own, no kiosk
func farm(cfg headwind.Config) {
	cfg["runDefaultLauncher"] = true
	cfg["permissive"] = true
	cfg["appPermissions"] = "ASKALL"
	cfg["kioskMode"] = false
	cfg["pushOptions"] = "mqttWorker"
	cfg["requestUpdates"] = "DONOTTRACK"
	// the password of the local admin screen of the agent: nobody needs it, Headwind MDM requires one
	cfg["password"] = randomHex(8)
	apps, _ := cfg["applications"].([]any)
	if apps == nil {
		if typed, ok := cfg["applications"].([]map[string]any); ok {
			for _, a := range typed {
				apps = append(apps, a)
			}
		}
	}
	kept := []any{}
	for _, a := range apps {
		if am, ok := a.(map[string]any); ok && am["pkg"] == AgentPackage {
			kept = append(kept, am)
		}
	}
	cfg["applications"] = kept
}

// ValidSerial reports a serial the agent can use as its device ID.
func ValidSerial(serial string) bool {
	return serialPattern.MatchString(serial) && !strings.Contains(serial, ":")
}

// Enroll prepares the server for the device: its own configuration and the device; the agent is set up over adb.
func (m *Manager) Enroll(serial, name, agentURL string) (*Setup, error) {
	if !ValidSerial(serial) {
		return nil, fmt.Errorf("invalid serial %q: the adb serial of a USB device", serial)
	}
	cfg, err := m.deviceConfig(serial)
	if err != nil {
		return nil, err
	}
	dev, err := m.HW.Device(serial)
	if err != nil {
		return nil, err
	}
	fresh := dev == nil
	if dev == nil {
		dev = &headwind.Device{Number: serial}
	}
	dev.ConfigurationID = cfg.ID()
	if name != "" {
		dev.Description = name
	}
	if err := m.HW.SaveDevice(headwind.Device{ID: dev.ID, Number: serial, Description: dev.Description,
		ConfigurationID: dev.ConfigurationID}); err != nil {
		return nil, err
	}
	if m.Known != nil {
		m.Known.Add(serial)
	}
	s := &Setup{Serial: serial, BaseURL: m.PublicURL, AgentURL: agentURL, New: fresh}
	// the agent takes the host and the path apart: --arg <scheme://host>, serverProject <path>
	base, project := m.PublicURL, ""
	if u, err := url.Parse(m.PublicURL); err == nil && strings.Trim(u.Path, "/") != "" {
		project = strings.Trim(u.Path, "/")
		u.Path = ""
		base = u.String()
	}
	staged := func(secret, token string) *Staged {
		st := &Staged{BaseURL: base, ServerProject: project, DeviceID: serial, Secret: secret, Token: token,
			MQTTPort: m.MQTTPort, Pin: m.Pins}
		if len(m.CA) > 0 {
			st.CA = base64.StdEncoding.EncodeToString(m.CA)
		}
		return st
	}
	// the token is the secret: an agent set up before accepts a new setup with it only
	if m.sharedFor(serial) {
		s.Secret = m.Secret
		s.Staged = staged(m.Secret, m.Secret)
		s.Configure = s.Staged.Command()
		s.Release = m.ReleaseCommand(serial)
	}
	if m.Keys.Enabled() {
		// an agent with the feature "device" takes any of the tokens: the shared secret of an agent before the
		// update (while allowed), its secret, its secret under the previous key
		token, legacy, previous := m.tokens(serial)
		s.DeviceSecret = token
		s.StagedDevice = staged(token, token)
		s.StagedDevice.Auth, s.StagedDevice.LegacyToken, s.StagedDevice.PreviousToken = FeatureDevice, legacy, previous
		s.ConfigureDevice = s.StagedDevice.Command()
		s.ReleaseDevice = m.ReleaseCommandDevice(serial)
	}
	configure := s.Configure
	if s.ConfigureDevice != "" {
		configure = s.ConfigureDevice
	}
	s.ADB = []string{
		"adb -s " + serial + " install -r mcloud-mdm-agent.apk",
		"adb -s " + serial + " shell dpm set-device-owner " + AgentAdmin,
		"adb -s " + serial + " shell pm grant " + AgentPackage + " " + SecurePermission,
		"adb -s " + serial + " shell " + configure,
		"adb -s " + serial + " shell am start -n " + AgentPackage + "/.ui.MainActivity",
	}
	return s, nil
}

// deviceConfig is the configuration of the device, created from the base configuration of Headwind MDM
func (m *Manager) deviceConfig(serial string) (headwind.Config, error) {
	list, err := m.HW.Configurations()
	if err != nil {
		return nil, err
	}
	base := 0
	for _, c := range list {
		if c.Name() == configPrefix+serial {
			return m.HW.Configuration(c.ID())
		}
		if c.Name() == baseConfigName || (base == 0 && !strings.HasPrefix(c.Name(), configPrefix)) {
			base = c.ID()
		}
	}
	if base == 0 {
		return nil, errors.New("Headwind MDM has no configuration to copy")
	}
	cfg, err := m.HW.CopyConfiguration(base, configPrefix+serial, "mcloud-mdm: the configuration of "+serial)
	if err != nil {
		return nil, err
	}
	farm(cfg)
	if err := m.HW.SaveConfiguration(cfg); err != nil {
		return nil, err
	}
	return m.HW.Configuration(cfg.ID())
}

// Device is an Android device of the admin UI.
type Device struct {
	Serial      string          `json:"serial"`
	Name        string          `json:"name,omitempty"`
	Model       string          `json:"model,omitempty"`
	OSVersion   string          `json:"os_version,omitempty"`
	Battery     int             `json:"battery,omitempty"`
	Owner       bool            `json:"device_owner"`
	Status      string          `json:"status,omitempty"`
	Agent       string          `json:"agent_version,omitempty"`
	LastSyncAt  string          `json:"last_sync_at,omitempty"`
	Presets     map[string]bool `json:"presets"`
	Pending     bool            `json:"pending"`
	Unmanaged   bool            `json:"unmanaged,omitempty"`
	Restriction string          `json:"restrictions,omitempty"`
	// Auth is how its agent authenticated last: device (its own secret), device-previous (its secret under
	// MDM_ANDROID_DEVICE_KEY_PREVIOUS: set it up again), shared (the shared secret) or unknown (not seen yet)
	Auth       string `json:"auth"`
	AuthSeenAt string `json:"auth_seen_at,omitempty"`
	// Health is what the agent (6.40.3-mcloud+) reports of the battery and the storage, Problems what is wrong
	Health   *Health  `json:"health,omitempty"`
	Problems []string `json:"problems,omitempty"`
}

// Device is the device of the serial, nil when Headwind MDM does not know it.
func (m *Manager) Device(serial string) (*Device, error) {
	list, err := m.Devices()
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Serial == serial {
			return &list[i], nil
		}
	}
	return nil, nil
}

// Devices are the devices of Headwind MDM with the presets of their configurations.
func (m *Manager) Devices() ([]Device, error) {
	devices, err := m.HW.Devices()
	if err != nil {
		return nil, err
	}
	configs, err := m.HW.Configurations()
	if err != nil {
		return nil, err
	}
	byID := map[int]headwind.Config{}
	for _, c := range configs {
		byID[c.ID()] = c
	}
	var ids []int
	for _, d := range devices {
		if cfg := byID[d.ConfigurationID]; cfg != nil && cfg.Name() == configPrefix+d.Number {
			ids = append(ids, cfg.ID())
		}
	}
	settings := m.agentSettings(ids)
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Device{}
	for _, d := range devices {
		cfg := byID[d.ConfigurationID]
		v := Device{Serial: d.Number, Name: d.Description, Status: d.StatusCode, Agent: d.AppVersion(AgentPackage),
			Presets: map[string]bool{}, Unmanaged: cfg == nil || cfg.Name() != configPrefix+d.Number}
		if d.Info != nil {
			v.Model, v.OSVersion, v.Battery, v.Owner = d.Info.Model, d.Info.AndroidVersion, d.Info.BatteryLevel, d.Info.MdmMode
		}
		var synced time.Time
		if d.LastUpdate > 0 {
			synced = time.UnixMilli(d.LastUpdate).UTC()
			v.LastSyncAt = synced.Format(time.RFC3339)
		}
		if cfg != nil {
			values, known := settings[cfg.ID()]
			for _, p := range Presets {
				// the state of a preset with settings is unknown until they are read: no key, "?" in the UI
				if len(p.Settings) > 0 && !known {
					continue
				}
				v.Presets[p.Name] = presetOn(cfg, values, p)
			}
			v.Restriction, _ = cfg["restrictions"].(string)
		}
		if at, ok := m.changed[d.Number]; ok {
			v.Pending = synced.Before(at)
		}
		v.Auth = "unknown"
		if m.Agents != nil {
			if seen, ok := m.Agents.Get(d.Number); ok {
				v.Auth, v.AuthSeenAt = string(seen.Mode), seen.LastSeenAt
			}
		}
		v.Health = ParseHealth(d.Custom3)
		if !v.Unmanaged {
			v.Problems = v.Health.Problems(v.Battery)
			// a preset of WRITE_SECURE_SETTINGS without the grant: the device needs a new enrollment
			if h := v.Health; h != nil && h.Secure != nil && !*h.Secure && (v.Presets["battery-limit"] || v.Presets["power-menu-off"]) {
				v.Problems = append(v.Problems, "no WRITE_SECURE_SETTINGS: enroll again")
			}
		}
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Serial < out[j].Serial })
	return out, nil
}

// agentSettings are the settings of the agent in the configurations of the IDs: the cached ones, the others read
// (8 at a time); a configuration that cannot be read is missing
func (m *Manager) agentSettings(ids []int) map[int]map[string]string {
	out := map[int]map[string]string{}
	var stale []int
	m.mu.Lock()
	for _, id := range ids {
		if c, ok := m.settings[id]; ok && m.now().Sub(c.at) < settingsTTL {
			out[id] = c.values
		} else {
			stale = append(stale, id)
		}
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	var lock sync.Mutex
	sem := make(chan struct{}, 8)
	for _, id := range stale {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			started := m.now()
			cfg, err := m.HW.ConfigurationSettings(id)
			if err != nil {
				return
			}
			values := m.cacheSettings(id, cfg.AppSettings(AgentPackage), started)
			lock.Lock()
			out[id] = values
			lock.Unlock()
		}(id)
	}
	wg.Wait()
	return out
}

// cacheSettings keeps the settings read at the time unless newer ones were cached meanwhile (a SetPreset during the
// read), and returns the cached ones
func (m *Manager) cacheSettings(id int, values map[string]string, at time.Time) map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.settings == nil {
		m.settings = map[int]cachedSettings{}
	}
	if c, ok := m.settings[id]; ok && c.at.After(at) {
		return c.values
	}
	m.settings[id] = cachedSettings{values: values, at: at}
	return values
}

func restrictionList(cfg headwind.Config) []string {
	s, _ := cfg["restrictions"].(string)
	var out []string
	for _, r := range strings.Split(s, ",") {
		if r = strings.TrimSpace(r); r != "" {
			out = append(out, r)
		}
	}
	return out
}

func presetOn(cfg headwind.Config, settings map[string]string, p *Preset) bool {
	have := restrictionList(cfg)
	for _, r := range p.Restrictions {
		if !slices.Contains(have, r) {
			return false
		}
	}
	for k, v := range p.On {
		if !same(cfg[k], v) {
			return false
		}
	}
	for k, v := range p.Settings {
		value, ok := settings[k]
		// a value of a parameter or of the day: any value but the one of off
		if !ok || value == "" || (strings.Contains(v, "{") && value == p.SettingsOff[k]) ||
			(!strings.Contains(v, "{") && value != v) {
			return false
		}
	}
	return true
}

// same compares a value of the JSON of Headwind MDM (float64, bool, nil) with a value of a preset
func same(got, want any) bool {
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(want)
	return string(a) == string(b)
}

var (
	proxyPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?:[0-9]{1,5}$`)
	hostPattern  = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$`)
	// accountPattern: the user ID of a Google account (People API: people/<ID>)
	accountPattern = regexp.MustCompile(`^[0-9]{1,30}$`)
)

// MaxFRPAccounts is the number of accounts of frp-accounts at most.
const MaxFRPAccounts = 10

// FRPAccounts validates a list of Google account IDs (comma or space separated) and returns it comma separated.
func FRPAccounts(value string) (string, error) {
	var list []string
	for _, a := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if !accountPattern.MatchString(a) {
			return "", fmt.Errorf("account %q: the user ID of a Google account, digits only (People API: people/<ID>)", a)
		}
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	if len(list) > MaxFRPAccounts {
		return "", fmt.Errorf("%d accounts at most", MaxFRPAccounts)
	}
	return strings.Join(list, ","), nil
}

// presetParam validates a parameter of a preset
func (m *Manager) presetParam(key, value string) (string, error) {
	value = strings.TrimSpace(value)
	switch key {
	case "accounts":
		if value == "" {
			value = m.FRPAccounts
		}
		list, err := FRPAccounts(value)
		if err != nil {
			return "", err
		}
		if list == "" {
			return "", errors.New("no account: the Google account IDs, or MDM_ANDROID_FRP_ACCOUNTS of the farm")
		}
		return list, nil
	case "text":
		if value == "" {
			return defaultLockText, nil
		}
		if len(value) > 200 || strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return "", errors.New("text: 200 characters at most, one line")
		}
	case "proxy":
		if !proxyPattern.MatchString(value) {
			return "", fmt.Errorf("proxy %q: host:port", value)
		}
		if port, _ := strconv.Atoi(value[strings.LastIndex(value, ":")+1:]); port < 1 || port > 65535 {
			return "", fmt.Errorf("proxy %q: a port 1-65535", value)
		}
	case "host":
		if len(value) > 253 || !hostPattern.MatchString(value) {
			return "", fmt.Errorf("host %q: a DNS name, e.g. dns.example.com", value)
		}
	default:
		return "", fmt.Errorf("unknown parameter %q", key)
	}
	return value, nil
}

// AgentAtLeast reports an agent version (6.40.3-mcloud) at least the version (6.40.3); an unknown one (the agent did
// not synchronize yet: the set of its enrollment runs at once) passes.
func AgentAtLeast(have, want string) bool {
	if have == "" {
		return true
	}
	parse := func(v string) []int {
		var out []int
		for _, part := range strings.Split(strings.SplitN(v, "-", 2)[0], ".") {
			n, err := strconv.Atoi(part)
			if err != nil {
				break
			}
			out = append(out, n)
		}
		return out
	}
	a, b := parse(have), parse(want)
	for i := range b {
		if i >= len(a) || a[i] < b[i] {
			return false
		}
		if a[i] > b[i] {
			return true
		}
	}
	return true
}

// CheckPreset validates a preset and its parameters before a job runs it.
func (m *Manager) CheckPreset(name string, on bool, params map[string]string) error {
	p := preset(name)
	if p == nil {
		return fmt.Errorf("no Android preset %q", name)
	}
	if on {
		for _, key := range p.Params {
			if _, err := m.presetParam(key, params[key]); err != nil {
				return fmt.Errorf("%s: %w", p.Title, err)
			}
		}
	}
	return nil
}

// SetPreset turns the preset of the device on or off in its configuration (on with its parameters); Headwind MDM
// pushes the change.
func (m *Manager) SetPreset(serial, name string, on bool, params map[string]string) error {
	p := preset(name)
	if p == nil {
		return fmt.Errorf("no preset %q", name)
	}
	values := map[string]string{"today": m.now().Format("01-02")}
	if on {
		for _, key := range p.Params {
			v, err := m.presetParam(key, params[key])
			if err != nil {
				return err
			}
			values[key] = v
		}
	}
	dev, err := m.HW.Device(serial)
	if err != nil {
		return err
	}
	if dev == nil {
		return fmt.Errorf("%s is not an Android device of the server", serial)
	}
	if have := dev.AppVersion(AgentPackage); p.Agent != "" && !AgentAtLeast(have, p.Agent) {
		return fmt.Errorf("%s needs the agent %s-mcloud+, the device has %s: update it (./zebrunner.sh mdm enroll)",
			p.Title, p.Agent, have)
	}
	cfg, err := m.HW.Configuration(dev.ConfigurationID)
	if err != nil {
		return err
	}
	if cfg.Name() != configPrefix+serial {
		return fmt.Errorf("%s uses the configuration %q of another device: enroll it again", serial, cfg.Name())
	}
	have := restrictionList(cfg)
	for _, r := range p.Restrictions {
		have = slices.DeleteFunc(have, func(x string) bool { return x == r })
		if on {
			have = append(have, r)
		}
	}
	cfg["restrictions"] = strings.Join(have, ",")
	fields := p.Off
	if on {
		fields = p.On
	}
	for k, v := range fields {
		cfg[k] = v
	}
	settings := p.SettingsOff
	if on {
		settings = p.Settings
	}
	if len(settings) > 0 {
		appID := cfg.AppID(AgentPackage)
		if appID == 0 {
			return fmt.Errorf("the configuration of %s has no agent (%s): enroll it again", serial, AgentPackage)
		}
		have := cfg.AppSettings(AgentPackage)
		for k, v := range settings {
			// on again (a set, a schedule): the day of an active freeze stays, a new one would be refused by Android
			if old := have[k]; on && strings.Contains(v, "{today}") && old != "" && old != p.SettingsOff[k] {
				continue
			}
			for key, value := range values {
				v = strings.ReplaceAll(v, "{"+key+"}", value)
			}
			cfg.SetAppSetting(appID, AgentPackage, k, v, m.now())
		}
	}
	if err := m.HW.SaveConfiguration(cfg); err != nil {
		return err
	}
	m.cacheSettings(cfg.ID(), cfg.AppSettings(AgentPackage), m.now())
	m.mu.Lock()
	if m.changed == nil {
		m.changed = map[string]time.Time{}
	}
	m.changed[serial] = m.now()
	m.mu.Unlock()
	return nil
}

// Delete removes the device and its configuration from the server; release the device first.
func (m *Manager) Delete(serial string) error {
	dev, err := m.HW.Device(serial)
	if err != nil {
		return err
	}
	if dev == nil {
		return fmt.Errorf("%s is not an Android device of the server", serial)
	}
	if err := m.HW.DeleteDevice(dev.ID); err != nil {
		return err
	}
	// its secret is accepted no more, its MQTT connection is closed; a new agent of the serial starts over
	if m.Known != nil {
		m.Known.Forget(serial)
	}
	if m.Agents != nil {
		if err := m.Agents.Forget(serial); err != nil {
			return err
		}
	}
	list, err := m.HW.Configurations()
	if err != nil {
		return err
	}
	for _, c := range list {
		if c.Name() == configPrefix+serial {
			return m.HW.DeleteConfiguration(c.ID())
		}
	}
	return nil
}
