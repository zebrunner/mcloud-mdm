package config

import (
	"strings"
	"testing"
	"time"
)

func env(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func valid() map[string]string {
	return map[string]string{
		"MDM_PUBLIC_URL":   "https://mcloud.example.com/",
		"NANOHUB_API_KEY":  "key",
		"MDM_ENROLL_TOKEN": "0123456789abcdef",
		"MDM_ADMIN_TOKEN":  "0123456789abcdef0123456789abcdef",
		"MDM_STF_URL":      "http://stf-api:3000",
		"MDM_STF_TOKEN":    "tok",
	}
}

func TestDefaults(t *testing.T) {
	c, err := Load(env(valid()))
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicURL != "https://mcloud.example.com" || c.SCEPURL != "https://mcloud.example.com/scep" {
		t.Errorf("urls: %q %q", c.PublicURL, c.SCEPURL)
	}
	if c.DeviceListen != ":8080" || c.AdminListen != ":8081" || c.ChallengeTTL != 10*time.Minute || c.CertDays != 365 {
		t.Errorf("defaults: %+v", c)
	}
}

func TestInvalid(t *testing.T) {
	values := map[string]string{
		"MDM_PUBLIC_URL":    "http://plain",
		"MDM_SCEP_URL":      "ftp://x",
		"MDM_ENROLL_TOKEN":  "short",
		"MDM_CHALLENGE_TTL": "soon",
		"MDM_CERT_DAYS":     "0",
		"LOGGER_LEVEL":      "LOUD",
		"MDM_TLS_CA_FILE":   "/nonexistent/ca.pem",
	}
	_, err := Load(env(values))
	if err == nil {
		t.Fatal("no error")
	}
	for _, name := range []string{"MDM_PUBLIC_URL", "MDM_SCEP_URL", "NANOHUB_API_KEY", "MDM_ENROLL_TOKEN", "MDM_ADMIN_TOKEN",
		"MDM_CHALLENGE_TTL", "MDM_CERT_DAYS", "LOGGER_LEVEL", "MDM_TLS_CA_FILE"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("%s is not reported: %v", name, err)
		}
	}
}

func TestSCEPOverride(t *testing.T) {
	values := valid()
	values["MDM_SCEP_URL"] = "http://10.0.0.1:8090/scep"
	c, err := Load(env(values))
	if err != nil || c.SCEPURL != "http://10.0.0.1:8090/scep" {
		t.Fatalf("%v %q", err, c.SCEPURL)
	}
}

func TestHeadwind(t *testing.T) {
	c, err := Load(env(valid()))
	if err != nil || c.HeadwindURL != "" {
		t.Fatalf("Android is off by default: %q %v", c.HeadwindURL, err)
	}
	values := valid()
	values["HMDM_URL"] = "http://mdm-hmdm:8080/"
	_, err = Load(env(values))
	for _, name := range []string{"HMDM_PASSWORD", "HMDM_SHARED_SECRET"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s is not reported: %v", name, err)
		}
	}
	values["HMDM_PASSWORD"] = "pass"
	values["HMDM_SHARED_SECRET"] = "0123456789abcdef"
	values["MDM_ANDROID_DEVICE_KEY"] = "0123456789abcdef0123456789abcdef"
	if c, err := Load(env(values)); err != nil || c.HeadwindPublicURL != "https://mcloud.example.com/hmdm" {
		t.Errorf("HMDM_PUBLIC_URL by default: %v %v", c, err)
	}
	values["HMDM_PUBLIC_URL"] = "https://mcloud.example.com/a/b"
	if _, err := Load(env(values)); err == nil || !strings.Contains(err.Error(), "HMDM_PUBLIC_URL") {
		t.Errorf("two path segments accepted: %v", err)
	}
	values["HMDM_PUBLIC_URL"] = "https://mcloud.example.com/hmdm/"
	values["HMDM_SHARED_SECRET"] = "0123456789abcdef"
	c, err = Load(env(values))
	if err != nil || c.HeadwindURL != "http://mdm-hmdm:8080" || c.HeadwindPublicURL != "https://mcloud.example.com/hmdm" ||
		c.HeadwindLogin != "admin" || c.HeadwindMQTTPort != 31443 {
		t.Errorf("valid: %+v %v", c, err)
	}
	values["HMDM_MQTT_PORT"] = "70000"
	if _, err := Load(env(values)); err == nil || !strings.Contains(err.Error(), "HMDM_MQTT_PORT") {
		t.Errorf("a bad MQTT port: %v", err)
	}
	values["HMDM_MQTT_PORT"] = ""
	values["HMDM_PUBLIC_URL"] = "http://192.168.1.1:9080"
	if c, err := Load(env(values)); err != nil || c.HeadwindMQTTPort != 31000 {
		t.Errorf("plain MQTT by default for http: %v %v", c, err)
	}
	values["HMDM_SHARED_SECRET"] = "0123456789:abcdef"
	if _, err := Load(env(values)); err == nil {
		t.Error("a secret with a colon breaks the adb setup and is accepted")
	}
}

func TestEnforceNodeBinding(t *testing.T) {
	c, err := Load(env(valid()))
	if err != nil || !c.EnforceNodeBinding {
		t.Fatalf("on by default: %v %v", c.EnforceNodeBinding, err)
	}
	values := valid()
	delete(values, "MDM_STF_URL")
	delete(values, "MDM_STF_TOKEN")
	if _, err := Load(env(values)); err == nil || !strings.Contains(err.Error(), "MDM_STF_URL") ||
		!strings.Contains(err.Error(), "MDM_ENFORCE_NODE_BINDING=false") {
		t.Errorf("no STF: %v", err)
	}
	values["MDM_ENFORCE_NODE_BINDING"] = "false"
	if c, err := Load(env(values)); err != nil || c.EnforceNodeBinding {
		t.Errorf("off without STF: %v %v", c, err)
	}
	values["MDM_ENFORCE_NODE_BINDING"] = "yes"
	if _, err := Load(env(values)); err == nil || !strings.Contains(err.Error(), "MDM_ENFORCE_NODE_BINDING") {
		t.Errorf("invalid: %v", err)
	}
}

func TestAndroidLegacySetup(t *testing.T) {
	c, err := Load(env(valid()))
	if err != nil || c.AndroidLegacySetup {
		t.Fatalf("the legacy setup is off by default: %v %v", c.AndroidLegacySetup, err)
	}
	v := valid()
	v["MDM_ANDROID_LEGACY_SETUP"] = "true"
	if c, err := Load(env(v)); err != nil || !c.AndroidLegacySetup {
		t.Errorf("true: %v %v", c.AndroidLegacySetup, err)
	}
	v["MDM_ANDROID_LEGACY_SETUP"] = "no"
	if _, err := Load(env(v)); err == nil || !strings.Contains(err.Error(), "MDM_ANDROID_LEGACY_SETUP") {
		t.Errorf("an invalid value: %v", err)
	}
}

func TestHeadwindTLSPin(t *testing.T) {
	v := valid()
	v["HMDM_URL"], v["HMDM_PASSWORD"], v["HMDM_SHARED_SECRET"] = "http://hmdm:8080", "p", "0123456789abcdef"
	v["MDM_ANDROID_DEVICE_KEY"] = "0123456789abcdef0123456789abcdef"
	pin := "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	v["HMDM_TLS_PIN"] = pin + ", " + pin
	if c, err := Load(env(v)); err != nil || c.HeadwindTLSPins != pin+","+pin {
		t.Errorf("two pins: %q %v", c.HeadwindTLSPins, err)
	}
	for _, bad := range []string{"abc", pin + ":x", strings.Repeat(pin+",", 4) + pin, pin + ",,"} {
		v["HMDM_TLS_PIN"] = bad
		if _, err := Load(env(v)); err == nil || !strings.Contains(err.Error(), "HMDM_TLS_PIN") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestAndroidDeviceSecrets(t *testing.T) {
	values := valid()
	values["HMDM_URL"] = "http://mcloud-mdm-hmdm:8080"
	values["HMDM_PASSWORD"] = "pass"
	values["HMDM_SHARED_SECRET"] = "0123456789abcdef"
	// the shared secret is off by default: Android needs the key of the secrets of the devices
	if _, err := Load(env(values)); err == nil || !strings.Contains(err.Error(), "MDM_ANDROID_DEVICE_KEY is empty") {
		t.Errorf("the shared secret off without a device key: %v", err)
	}
	values["MDM_ANDROID_SHARED_SECRET_ALLOWED"] = "true"
	c, err := Load(env(values))
	if err != nil || c.AndroidDeviceKey != "" || c.AndroidSharedOff || c.AndroidMQTTListen != ":1883" ||
		c.HeadwindMQTTBroker != "mcloud-mdm-hmdm:31000" {
		t.Fatalf("the shared secret allowed without a device key: %+v %v", c, err)
	}
	// without Android no key is needed
	if c, err := Load(env(valid())); err != nil || !c.AndroidSharedOff {
		t.Errorf("no Android: %+v %v", c, err)
	}
	values["MDM_ANDROID_DEVICE_KEY"] = "short"
	values["MDM_ANDROID_DEVICE_KEY_PREVIOUS"] = "short"
	values["MDM_ANDROID_SHARED_SECRET_ALLOWED"] = "no"
	values["MDM_ANDROID_MQTT_LISTEN"] = "1883"
	values["HMDM_MQTT_BROKER"] = "broker"
	_, err = Load(env(values))
	for _, name := range []string{"MDM_ANDROID_DEVICE_KEY:", "MDM_ANDROID_DEVICE_KEY_PREVIOUS", "MDM_ANDROID_SHARED_SECRET_ALLOWED",
		"MDM_ANDROID_MQTT_LISTEN", "HMDM_MQTT_BROKER"} {
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s is not reported: %v", name, err)
		}
	}
	values["MDM_ANDROID_DEVICE_KEY"] = "0123456789abcdef0123456789abcdef"
	values["MDM_ANDROID_DEVICE_KEY_PREVIOUS"] = "0123456789abcdef0123456789abcdef"
	values["MDM_ANDROID_SHARED_SECRET_ALLOWED"] = "false"
	values["MDM_ANDROID_MQTT_LISTEN"] = ""
	values["HMDM_MQTT_BROKER"] = "10.0.0.5:1883"
	if _, err := Load(env(values)); err == nil || !strings.Contains(err.Error(), "MDM_ANDROID_DEVICE_KEY_PREVIOUS") {
		t.Errorf("the same key twice: %v", err)
	}
	values["MDM_ANDROID_DEVICE_KEY_PREVIOUS"] = ""
	c, err = Load(env(values))
	if err != nil || !c.AndroidSharedOff || c.AndroidMQTTListen != ":1883" || c.HeadwindMQTTBroker != "10.0.0.5:1883" {
		t.Errorf("valid: %+v %v", c, err)
	}
}

func TestAndroidFRPAccounts(t *testing.T) {
	v := valid()
	v["MDM_ANDROID_FRP_ACCOUNTS"] = "100000000000000000001, 100000000000000000002"
	if c, err := Load(env(v)); err != nil || c.AndroidFRPAccounts != "100000000000000000001,100000000000000000002" {
		t.Errorf("valid: %+v %v", c, err)
	}
	v["MDM_ANDROID_FRP_ACCOUNTS"] = "user@example.com"
	if _, err := Load(env(v)); err == nil || !strings.Contains(err.Error(), "MDM_ANDROID_FRP_ACCOUNTS") {
		t.Errorf("an email: %v", err)
	}
}
