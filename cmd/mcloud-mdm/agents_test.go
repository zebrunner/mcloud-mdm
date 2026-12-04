package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zebrunner/mcloud-mdm/internal/admin"
	"github.com/zebrunner/mcloud-mdm/internal/agentauth"
	"github.com/zebrunner/mcloud-mdm/internal/android"
	"github.com/zebrunner/mcloud-mdm/internal/config"
	"github.com/zebrunner/mcloud-mdm/internal/device"
	"github.com/zebrunner/mcloud-mdm/internal/headwind"
)

// fakeHeadwind answers the login, the devices, the configurations and the configuration of an agent
func fakeHeadwind() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rest/public/jwt/login":
			_, _ = io.WriteString(w, `{"id_token":"jwt"}`)
		case "/rest/private/devices/search":
			_, _ = io.WriteString(w, `{"status":"OK","data":{"devices":{"items":[{"number":"SER001","configurationId":1,`+
				`"launcherVersion":"6.40.2-mcloud"},{"number":"SER002","configurationId":2,"launcherVersion":"6.40",`+
				`"info":{"applications":[{"pkg":"com.hmdm.launcher","version":"6.40.1-mcloud"}]}}]}}}`)
		case "/rest/private/configurations/search":
			_, _ = io.WriteString(w, `{"status":"OK","data":[{"id":1,"name":"mcloud-SER001"},{"id":2,"name":"mcloud-SER002"}]}`)
		case "/rest/public/sync/configuration/SER001":
			if r.Header.Get("X-Request-Signature") != agentauth.LegacySignature("0123456789abcdef"+"SER001") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, `{"status":"OK","message":null,"data":{"a":1}}`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestAgentsWiring(t *testing.T) {
	hw := httptest.NewServer(fakeHeadwind())
	defer hw.Close()
	cfg := &config.Config{HeadwindURL: hw.URL, HeadwindPublicURL: "https://m.example.com/hmdm", HeadwindSecret: "0123456789abcdef",
		AndroidDeviceKey: "0123456789abcdef0123456789abcdef", DataDir: t.TempDir(), AndroidMQTTListen: "127.0.0.1:0",
		HeadwindMQTTBroker: "127.0.0.1:1", AdminToken: "0123456789abcdef0123456789abcdef"}
	log := slog.New(slog.DiscardHandler)
	mgr := &android.Manager{HW: headwind.New(hw.URL, "admin", "x"), PublicURL: cfg.HeadwindPublicURL, Secret: cfg.HeadwindSecret}
	dev := &device.Server{Config: cfg, Log: log, Android: mgr}
	closeProxy, err := agents(context.Background(), cfg, mgr, dev, log)
	if err != nil {
		t.Fatal(err)
	}
	defer closeProxy()
	srv := httptest.NewServer(dev.Handler())
	defer srv.Close()
	// an agent with the secret of its device gets its configuration through the gateway, signed
	uri := "/hmdm/rest/public/sync/configuration/SER001"
	secret := mgr.Keys.Secret("SER001")
	req, _ := http.NewRequest(http.MethodGet, srv.URL+uri, nil)
	req.Header.Set(agentauth.HeaderDevice, "SER001")
	req.Header.Set(agentauth.HeaderSignature, agentauth.SignaturePrefix+agentauth.RequestSignature(secret, "SER001", "GET", uri,
		agentauth.BodyHash(nil)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Response-Signature") != agentauth.ConfigSignature(secret, "SER001", `{"a":1}`) {
		t.Errorf("gateway: %d %v", resp.StatusCode, resp.Header)
	}
	// the summary of the agents: the doctor of MCloud prints it
	adm := &admin.Server{Config: cfg, Android: mgr, Log: log}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	as := &http.Server{Handler: adm.Handler()}
	go func() { _ = as.Serve(l) }()
	defer as.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	cfg.AdminListen = ":" + port
	var out bytes.Buffer
	if code := printAgents(cfg, &out); code != 0 || !strings.HasPrefix(out.String(),
		"android agents: 1 device secret, 0 previous device key, 0 shared secret, 1 not seen (MDM_ANDROID_DEVICE_KEY set, "+
			"the shared secret allowed)\nSER002 unknown agent=6.40.1-mcloud seen=\n") {
		t.Errorf("summary: %d %q", code, out.String())
	}
	wrong := *cfg
	wrong.AdminToken = "wrong-token-0123456789abcdef0123"
	if code := printAgents(&wrong, &out); code != 1 {
		t.Errorf("a wrong token: %d", code)
	}
}
