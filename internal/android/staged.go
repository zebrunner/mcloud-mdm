package android

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// The staged form of the agent (its status lists the feature "staged", Android 9+ where content write exists): the
// parameters of setup and release go to the provider on the stdin of
//
//	content write --uri content://com.hmdm.launcher.mcloud/<setup|release>
//
// then `content call --method <setup|release>` without arguments uses them. The arguments of every process on the
// device are readable by every process of the shell uid (/proc/<pid>/cmdline): the secret goes there no more.
const (
	// StagedFeature is the feature of the status of an agent with the staged form
	StagedFeature = "staged"
	// StagedMinSDK is the first Android with content write (Android 9)
	StagedMinSDK = 28
)

// Staged is the JSON of the staged setup: the names of the extras of the argument form, the base URL that is --arg
// there.
type Staged struct {
	BaseURL       string `json:"baseUrl"`
	ServerProject string `json:"serverProject,omitempty"`
	DeviceID      string `json:"deviceId"`
	Secret        string `json:"secret"`
	Token         string `json:"token"`
	MQTTPort      int    `json:"mqttPort,omitempty"`
	CA            string `json:"ca,omitempty"`
	Pin           string `json:"pin,omitempty"`
	// Auth "device": the secret is the one of the device, the agent signs its requests with it and checks the
	// signatures of its pushes (the feature "device"); the agent accepts any of Token, LegacyToken, PreviousToken
	Auth          string `json:"auth,omitempty"`
	LegacyToken   string `json:"legacyToken,omitempty"`
	PreviousToken string `json:"previousToken,omitempty"`
}

// Command is the argument form of the setup: content call ... --method setup --arg <base URL> --extra ... Its
// secrets are in the command line of the device, which every process of the shell uid reads: the nodes get it with
// MDM_ANDROID_LEGACY_SETUP=true only (Android 8, the agents without the staged form).
func (s *Staged) Command() string {
	cmd := fmt.Sprintf("content call --uri %s --method setup --arg %s --extra deviceId:s:%s --extra secret:s:%s --extra token:s:%s",
		SetupURI, s.BaseURL, s.DeviceID, s.Secret, s.Token)
	if s.ServerProject != "" {
		cmd += " --extra serverProject:s:" + s.ServerProject
	}
	if s.MQTTPort > 0 {
		cmd += fmt.Sprintf(" --extra mqttPort:i:%d", s.MQTTPort)
	}
	if s.CA != "" {
		cmd += " --extra ca:s:" + s.CA
	}
	if s.Pin != "" {
		cmd += " --extra pin:s:" + s.Pin
	}
	for _, x := range [][2]string{{"auth", s.Auth}, {"legacyToken", s.LegacyToken}, {"previousToken", s.PreviousToken}} {
		if x[1] != "" {
			cmd += " --extra " + x[0] + ":s:" + x[1]
		}
	}
	return cmd
}

// StagedJSON is the JSON of the staged setup on one line, for a single-quoted shell word: none of its values has a
// quote (the URL, the serial, the secret and the pins are checked, the CA is base64).
func (s *Staged) StagedJSON() (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(string(raw), "'\n") {
		return "", errors.New("the staged setup has a quote or a line end")
	}
	return string(raw), nil
}

// StagedRelease is the JSON of the staged release: the shared secret as the token; empty when it is not allowed for
// the device.
func (m *Manager) StagedRelease(serial string) string {
	if !ValidSerial(serial) || !m.sharedFor(serial) {
		return ""
	}
	raw, _ := json.Marshal(map[string]string{"token": m.Secret})
	return string(raw)
}

// StagedReleaseDevice is the JSON of the staged release of an agent with the feature "device": its secret as the
// token, the other tokens it may still have; empty without MDM_ANDROID_DEVICE_KEY.
func (m *Manager) StagedReleaseDevice(serial string) string {
	if !m.Keys.Enabled() || !ValidSerial(serial) {
		return ""
	}
	token, legacy, previous := m.tokens(serial)
	out := map[string]string{"token": token}
	if legacy != "" {
		out["legacyToken"] = legacy
	}
	if previous != "" {
		out["previousToken"] = previous
	}
	raw, _ := json.Marshal(out)
	return string(raw)
}
