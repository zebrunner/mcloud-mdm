package gateway

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/zebrunner/mcloud-mdm/internal/agentauth"
)

const (
	testKey    = "0123456789abcdef0123456789abcdef"
	testShared = "shared-secret-0123"
)

// headwind is a fake Headwind MDM: it records the requests and answers a configuration
type headwind struct {
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
}

func (h *headwind) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	h.mu.Lock()
	h.requests = append(h.requests, r)
	h.bodies = append(h.bodies, string(body))
	h.mu.Unlock()
	if strings.HasPrefix(r.URL.Path, "/rest/public/sync/configuration/") {
		w.Header().Set("X-Response-Signature", "HEADWIND")
		_, _ = w.Write([]byte(`{"status":"OK","message":null,"data":{"backgroundColor": "#fff", "applications":[]}}`))
		return
	}
	_, _ = w.Write([]byte(`{"status":"OK"}`))
}

func (h *headwind) last() (*http.Request, string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.requests) == 0 {
		return nil, ""
	}
	return h.requests[len(h.requests)-1], h.bodies[len(h.bodies)-1]
}

func (h *headwind) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.requests)
}

type known map[string]bool

func (k known) Known(serial string) (bool, error) { return k[serial], nil }

func setup(t *testing.T) (*Gateway, *headwind, *httptest.Server) {
	t.Helper()
	hw := &headwind{}
	up := httptest.NewServer(hw)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	reg, err := agentauth.OpenRegistry(filepath.Join(t.TempDir(), "agents.json"))
	if err != nil {
		t.Fatal(err)
	}
	g := &Gateway{Upstream: u, Prefix: "/hmdm", Keys: &agentauth.Keys{Device: testKey, Shared: testShared, SharedAllowed: true},
		Registry: reg, Known: known{"SER001": true, "SER002": true}, Log: slog.New(slog.DiscardHandler)}
	g.Init()
	mux := http.NewServeMux()
	mux.Handle("/hmdm/rest/", g)
	mux.Handle("/hmdm/files/", g)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return g, hw, srv
}

// signed sends a request of an agent with its own secret (the key of the gateway unless secret is given)
func signed(t *testing.T, srv *httptest.Server, method, uri, device, secret, body string) *http.Response {
	t.Helper()
	if secret == "" {
		secret = (&agentauth.Keys{Device: testKey}).Secret(device)
	}
	req, _ := http.NewRequest(method, srv.URL+uri, strings.NewReader(body))
	req.Header.Set(agentauth.HeaderDevice, device)
	req.Header.Set(agentauth.HeaderSignature, agentauth.SignaturePrefix+
		agentauth.RequestSignature(secret, device, method, uri, agentauth.BodyHash([]byte(body))))
	req.Header.Set("X-Request-Signature", "FROM-THE-AGENT")
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestDeviceConfiguration(t *testing.T) {
	g, hw, srv := setup(t)
	resp := signed(t, srv, http.MethodGet, "/hmdm/rest/public/sync/configuration/SER001", "SER001", "", "")
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	up, _ := hw.last()
	if up.URL.Path != "/rest/public/sync/configuration/SER001" {
		t.Errorf("upstream path %s", up.URL.Path)
	}
	// Headwind MDM gets the signature of the shared secret, never the headers of the agent
	if got := up.Header.Get("X-Request-Signature"); got != agentauth.LegacySignature(testShared+"SER001") {
		t.Errorf("upstream signature %s", got)
	}
	if up.Header.Get(agentauth.HeaderDevice) != "" || up.Header.Get(agentauth.HeaderSignature) != "" {
		t.Error("the headers of the agent reached Headwind MDM")
	}
	// the configuration is signed with the secret of the device
	secret := g.Keys.Secret("SER001")
	data, _ := agentauth.ConfigData(body)
	if got := resp.Header.Get("X-Response-Signature"); got != agentauth.ConfigSignature(secret, "SER001", data) || data != `{"backgroundColor":"#fff","applications":[]}` {
		t.Errorf("response signature %s of %s", got, data)
	}
	if s, ok := g.Registry.Get("SER001"); !ok || s.Mode != agentauth.ModeDevice || !g.Registry.Migrated("SER001") {
		t.Errorf("registry %+v", s)
	}
}

func TestDeviceRefusals(t *testing.T) {
	g, hw, srv := setup(t)
	other := (&agentauth.Keys{Device: testKey}).Secret("SER002")
	cases := []struct {
		name, method, uri, device, secret, body string
	}{
		{"the secret of another device", "GET", "/hmdm/rest/public/sync/configuration/SER001", "SER001", other, ""},
		{"a request about another device", "GET", "/hmdm/rest/public/sync/configuration/SER002", "SER001", "", ""},
		{"a plugin of another device", "PUT", "/hmdm/rest/plugins/deviceinfo/deviceinfo/public/SER002", "SER001", "", "[]"},
		{"the info of another device", "POST", "/hmdm/rest/public/sync/info", "SER001", "", `{"deviceId":"SER002"}`},
		{"not a device of the server", "GET", "/hmdm/rest/public/sync/configuration/SER003", "SER003", "", ""},
		{"an invalid device", "GET", "/hmdm/rest/public/sync/configuration/a", "a", "", ""},
	}
	for _, c := range cases {
		if resp := signed(t, srv, c.method, c.uri, c.device, c.secret, c.body); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", c.name, resp.StatusCode)
		}
	}
	// a body changed after the signature
	req, _ := http.NewRequest("POST", srv.URL+"/hmdm/rest/public/sync/info", strings.NewReader(`{"deviceId":"SER001","x":2}`))
	req.Header.Set(agentauth.HeaderDevice, "SER001")
	req.Header.Set(agentauth.HeaderSignature, agentauth.SignaturePrefix+agentauth.RequestSignature(g.Keys.Secret("SER001"),
		"SER001", "POST", "/hmdm/rest/public/sync/info", agentauth.BodyHash([]byte(`{"deviceId":"SER001","x":1}`))))
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Errorf("a changed body: %v %v", resp, err)
	}
	if n := hw.count(); n != 0 {
		t.Errorf("%d refused requests reached Headwind MDM", n)
	}
	// no key: the device headers are refused
	g.Keys = &agentauth.Keys{Shared: testShared, SharedAllowed: true}
	if resp := signed(t, srv, "GET", "/hmdm/rest/public/sync/configuration/SER001", "SER001", "", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("no key: %d", resp.StatusCode)
	}
}

func TestDevicePaths(t *testing.T) {
	g, hw, srv := setup(t)
	if resp := signed(t, srv, "POST", "/hmdm/rest/public/sync/info", "SER001", "", `{"deviceId":"SER001"}`); resp.StatusCode != http.StatusOK {
		t.Errorf("info: %d", resp.StatusCode)
	}
	if _, body := hw.last(); body != `{"deviceId":"SER001"}` {
		t.Errorf("the body reached Headwind MDM changed: %q", body)
	}
	if resp := signed(t, srv, "GET", "/hmdm/files/app%201.apk", "SER001", "", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("file: %d", resp.StatusCode)
	}
	if up, _ := hw.last(); up.Header.Get("X-Request-Signature") != agentauth.LegacySignature(testShared+"app 1.apk") {
		t.Errorf("file signature %s", up.Header.Get("X-Request-Signature"))
	}
	if resp := signed(t, srv, "GET", "/hmdm/rest/notification/polling/SER001", "SER001", "", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("polling: %d", resp.StatusCode)
	}
	if up, _ := hw.last(); up.Header.Get("X-Request-Signature") != agentauth.LegacySignature(testShared+"/rest/notification/polling/SER001") {
		t.Errorf("polling signature %s", up.Header.Get("X-Request-Signature"))
	}
	if resp := signed(t, srv, "GET", "/hmdm/rest/private/devices", "SER001", "", ""); resp.StatusCode != http.StatusNotFound {
		t.Errorf("another path of Headwind MDM: %d", resp.StatusCode)
	}
	// a secret of the previous key during a rotation
	prev := "fedcba9876543210fedcba9876543210"
	g.Keys.Previous = prev
	if resp := signed(t, srv, "GET", "/hmdm/rest/public/sync/configuration/SER002", "SER002", (&agentauth.Keys{Device: prev}).Secret("SER002"), ""); resp.StatusCode != http.StatusOK {
		t.Errorf("previous key: %d", resp.StatusCode)
	}
	if s, _ := g.Registry.Get("SER002"); s.Mode != agentauth.ModePrevious {
		t.Errorf("previous mode %+v", s)
	}
}

func legacy(t *testing.T, srv *httptest.Server, uri, signature string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", srv.URL+uri, nil)
	req.Header.Set("X-Request-Signature", signature)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestLegacy(t *testing.T) {
	g, hw, srv := setup(t)
	sig := agentauth.LegacySignature(testShared + "SER001")
	resp := legacy(t, srv, "/hmdm/rest/public/sync/configuration/SER001", sig)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Response-Signature") != "HEADWIND" {
		t.Errorf("legacy: %d %s", resp.StatusCode, resp.Header.Get("X-Response-Signature"))
	}
	if up, _ := hw.last(); up.Header.Get("X-Request-Signature") != sig || up.URL.Path != "/rest/public/sync/configuration/SER001" {
		t.Errorf("legacy upstream %v", up.Header)
	}
	if s, ok := g.Registry.Get("SER001"); !ok || s.Mode != agentauth.ModeShared || g.Registry.Migrated("SER001") {
		t.Errorf("legacy registry %+v", s)
	}
	// once the device used its own secret, the shared secret is refused for it
	signed(t, srv, "GET", "/hmdm/rest/public/sync/configuration/SER001", "SER001", "", "")
	n := hw.count()
	if resp := legacy(t, srv, "/hmdm/rest/public/sync/configuration/SER001", sig); resp.StatusCode != http.StatusForbidden {
		t.Errorf("downgrade: %d", resp.StatusCode)
	}
	if resp := legacy(t, srv, "/hmdm/rest/plugins/devicelog/log/rules/SER001", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("downgrade of a plugin: %d", resp.StatusCode)
	}
	if hw.count() != n {
		t.Error("a downgrade reached Headwind MDM")
	}
	// MDM_ANDROID_SHARED_SECRET_ALLOWED=false
	g.Keys.SharedAllowed = false
	if resp := legacy(t, srv, "/hmdm/rest/public/sync/configuration/SER002", agentauth.LegacySignature(testShared+"SER002")); resp.StatusCode != http.StatusForbidden {
		t.Errorf("shared secret off: %d", resp.StatusCode)
	}
	if resp := legacy(t, srv, "/hmdm/files/x.apk", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("shared secret off, a file: %d", resp.StatusCode)
	}
}
