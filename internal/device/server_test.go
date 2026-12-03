package device

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"howett.net/plist"

	"github.com/zebrunner/mcloud-mdm/internal/agentauth"
	"github.com/zebrunner/mcloud-mdm/internal/android"
	"github.com/zebrunner/mcloud-mdm/internal/config"
	"github.com/zebrunner/mcloud-mdm/internal/scep"
	"github.com/zebrunner/mcloud-mdm/internal/state"
)

func server(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	ca, _, err := scep.LoadOrCreateCA(dir, "Org")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := &config.Config{PublicURL: "https://m.example.com", SCEPURL: "https://m.example.com/scep",
		EnrollToken: "0123456789abcdef", ProfileID: "com.example.mdm", OrgName: "Org"}
	reg, err := scep.OpenRegistry(dir + "/identities.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(c, &scep.Server{CA: ca, Challenges: scep.NewChallenges(time.Minute), Days: 1, Log: log, Registry: reg}, st, log)
	if err != nil {
		t.Fatal(err)
	}
	// the argument forms too (MDM_ANDROID_LEGACY_SETUP=true, an opt-in), MDM_ENFORCE_NODE_BINDING=false
	c.AndroidLegacySetup = true
	return s, httptest.NewServer(s.Handler())
}

func get(t *testing.T, url, token string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func TestEnroll(t *testing.T) {
	s, srv := server(t)
	defer srv.Close()
	if code, _ := get(t, srv.URL+"/mdm/enroll", ""); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
	if code, _ := get(t, srv.URL+"/mdm/enroll", "wrong-token-000000"); code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", code)
	}
	if code, body := get(t, srv.URL+"/mdm/enroll", "0123456789abcdef"); code != http.StatusServiceUnavailable ||
		!strings.Contains(string(body), "push certificate") {
		t.Errorf("no push certificate: %d %s", code, body)
	}
	_ = s.State.SetPushCert("com.apple.mgmt.External.t", "2027")
	if code, _ := get(t, srv.URL+"/mdm/enroll?udid=../../x", "0123456789abcdef"); code != http.StatusBadRequest {
		t.Errorf("invalid udid: %d", code)
	}
	code, body := get(t, srv.URL+"/mdm/enroll?udid=00008020-000A1B2C3D4E002E&name=iPhone_XR", "0123456789abcdef")
	if code != http.StatusOK {
		t.Fatalf("enroll: %d %s", code, body)
	}
	if name := s.State.Name("00008020-000A1B2C3D4E002E"); name != "iPhone_XR" {
		t.Errorf("the name of the device: %q", name)
	}
	if _, known := s.State.Device("00008020-000A1B2C3D4E002E"); known {
		t.Error("a profile request is not an enrollment")
	}
	var m map[string]any
	if _, err := plist.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	var challenge, subject string
	for _, p := range m["PayloadContent"].([]any) {
		pm := p.(map[string]any)
		if pm["PayloadType"] == "com.apple.security.scep" {
			c := pm["PayloadContent"].(map[string]any)
			challenge = c["Challenge"].(string)
			subject = c["Subject"].([]any)[0].([]any)[0].([]any)[1].(string)
		}
	}
	if !strings.HasPrefix(subject, "mcloud-mdm-00008020-000A1B2C3D4E002E-") {
		t.Errorf("subject %q", subject)
	}
	if !s.SCEP.Challenges.Consume(challenge) || s.SCEP.Challenges.Consume(challenge) {
		t.Error("the challenge of the profile is not one-time")
	}
}

func TestHealth(t *testing.T) {
	_, srv := server(t)
	defer srv.Close()
	if code, body := get(t, srv.URL+"/healthz", ""); code != http.StatusOK || string(body) != "ok\n" {
		t.Errorf("health: %d %s", code, body)
	}
	if code, _ := get(t, srv.URL+"/scep?operation=GetCACaps", ""); code != http.StatusOK {
		t.Errorf("scep: %d", code)
	}
	if code, _ := get(t, srv.URL+"/api/state", ""); code != http.StatusNotFound {
		t.Errorf("the admin API on the device listener: %d", code)
	}
}

func TestAndroidEndpoints(t *testing.T) {
	s, srv := server(t)
	defer srv.Close()
	s.Config.AgentAPK = t.TempDir() + "/agent.apk"
	if code, _ := get(t, srv.URL+"/android/enroll?serial=SER001", ""); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
	if code, _ := get(t, srv.URL+"/android/enroll?serial=SER001", "0123456789abcdef"); code != http.StatusNotFound {
		t.Errorf("no Headwind MDM: %d", code)
	}
	if code, _ := get(t, srv.URL+"/android/status?serial=SER001", "0123456789abcdef"); code != http.StatusNotFound {
		t.Errorf("status without Headwind MDM: %d", code)
	}
	if code, _ := get(t, srv.URL+"/android/release", ""); code != http.StatusUnauthorized {
		t.Errorf("release without the token: %d", code)
	}
	s.Android = &android.Manager{Secret: "0123456789abcdef0123"}
	// no release command for every device: the serial is required
	if code, body := get(t, srv.URL+"/android/release", "0123456789abcdef"); code != http.StatusBadRequest ||
		strings.Contains(string(body), "0123456789abcdef0123") {
		t.Errorf("release without a serial: %d %q", code, body)
	}
	code, body := get(t, srv.URL+"/android/release?serial=SER001", "0123456789abcdef")
	if code != http.StatusOK || !strings.Contains(string(body), "--method release --extra token:s:0123456789abcdef0123") {
		t.Errorf("release: %d %q", code, body)
	}
	// a node with the staged form: the JSON for the stdin of content write and the command of the argument form
	code, body = get(t, srv.URL+"/android/release?serial=SER001&staged=1", "0123456789abcdef")
	if code != http.StatusOK || string(body) != "staged={\"token\":\"0123456789abcdef0123\"}\n"+
		"command=content call --uri content://com.hmdm.launcher.mcloud --method release --extra token:s:0123456789abcdef0123\n" {
		t.Errorf("staged release: %d %q", code, body)
	}
	// MDM_ANDROID_LEGACY_SETUP=false: the staged form only, no command with the secret in its arguments
	s.Config.AndroidLegacySetup = false
	if code, body := get(t, srv.URL+"/android/release?serial=SER001", "0123456789abcdef"); code != http.StatusConflict ||
		strings.Contains(string(body), "0123456789abcdef0123") {
		t.Errorf("the argument form refused: %d %q", code, body)
	}
	if code, body := get(t, srv.URL+"/android/release?serial=SER001&staged=1", "0123456789abcdef"); code != http.StatusOK ||
		string(body) != "staged={\"token\":\"0123456789abcdef0123\"}\n" {
		t.Errorf("the staged form only: %d %q", code, body)
	}
	if code, _ := get(t, srv.URL+"/android/enroll?serial=SER001&format=shell", "0123456789abcdef"); code != http.StatusConflict {
		t.Errorf("an enrollment in the argument form refused: %d", code)
	}
	s.Config.AndroidLegacySetup = true
	if code, _ := get(t, srv.URL+"/android/agent.apk", ""); code != http.StatusNotFound {
		t.Errorf("no APK: %d", code)
	}
	if err := os.WriteFile(s.Config.AgentAPK, []byte("PK apk"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, body := get(t, srv.URL+"/android/agent.apk", ""); code != http.StatusOK || string(body) != "PK apk" {
		t.Errorf("APK: %d %q", code, body)
	}
}

func TestAndroidReleaseDeviceSecret(t *testing.T) {
	s, srv := server(t)
	defer srv.Close()
	keys := &agentauth.Keys{Device: "0123456789abcdef0123456789abcdef", Shared: "0123456789abcdef0123", SharedAllowed: true}
	s.Android = &android.Manager{Secret: "0123456789abcdef0123", Keys: keys}
	d := keys.Secret("SER001")
	code, body := get(t, srv.URL+"/android/release?serial=SER001&staged=1", "0123456789abcdef")
	want := `staged_device={"legacyToken":"0123456789abcdef0123","token":"` + d + `"}` + "\n" +
		"command_device=content call --uri content://com.hmdm.launcher.mcloud --method release --extra token:s:" + d +
		" --extra legacyToken:s:0123456789abcdef0123\n" +
		`staged={"token":"0123456789abcdef0123"}` + "\n" +
		"command=content call --uri content://com.hmdm.launcher.mcloud --method release --extra token:s:0123456789abcdef0123\n"
	if code != http.StatusOK || string(body) != want {
		t.Errorf("release with both secrets: %d %q", code, body)
	}
	// MDM_ANDROID_SHARED_SECRET_ALLOWED=false and MDM_ANDROID_LEGACY_SETUP=false: the staged device form only
	s.Config.AndroidSharedOff, s.Config.AndroidLegacySetup, keys.SharedAllowed = true, false, false
	code, body = get(t, srv.URL+"/android/release?serial=SER001&staged=1", "0123456789abcdef")
	if code != http.StatusOK || string(body) != `staged_device={"token":"`+d+`"}`+"\n" {
		t.Errorf("the device secret only: %d %q", code, body)
	}
	// an older node (no staged=1) gets nothing with the shared secret
	s.Config.AndroidLegacySetup = true
	if code, body := get(t, srv.URL+"/android/release?serial=SER001", "0123456789abcdef"); code != http.StatusConflict ||
		strings.Contains(string(body), "0123456789abcdef0123") {
		t.Errorf("an older node: %d %q", code, body)
	}
	if code, _ := get(t, srv.URL+"/android/enroll?serial=SER001&format=shell", "0123456789abcdef"); code != http.StatusConflict {
		t.Errorf("an older node enrolls: %d", code)
	}
}

func TestAndroidReleaseMigratedAgent(t *testing.T) {
	s, srv := server(t)
	defer srv.Close()
	reg, err := agentauth.OpenRegistry(t.TempDir() + "/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Seen("SER001", agentauth.ModeDevice, "gateway"); err != nil {
		t.Fatal(err)
	}
	keys := &agentauth.Keys{Device: "0123456789abcdef0123456789abcdef", Shared: "0123456789abcdef0123", SharedAllowed: true}
	s.Android = &android.Manager{Secret: "0123456789abcdef0123", Keys: keys, Agents: reg}
	d := keys.Secret("SER001")
	// the agent has its own secret: no node gets the shared secret for it
	code, body := get(t, srv.URL+"/android/release?serial=SER001&staged=1", "0123456789abcdef")
	if code != http.StatusOK || string(body) != `staged_device={"token":"`+d+`"}`+"\n"+
		"command_device=content call --uri content://com.hmdm.launcher.mcloud --method release --extra token:s:"+d+"\n" {
		t.Errorf("release of a migrated agent: %d %q", code, body)
	}
	if code, body := get(t, srv.URL+"/android/release?serial=SER001", "0123456789abcdef"); code != http.StatusConflict ||
		strings.Contains(string(body), "0123456789abcdef0123") {
		t.Errorf("an older node for a migrated agent: %d %q", code, body)
	}
	// another device still gets the shared form
	if code, body := get(t, srv.URL+"/android/release?serial=SER002", "0123456789abcdef"); code != http.StatusOK ||
		!strings.Contains(string(body), "token:s:0123456789abcdef0123") {
		t.Errorf("an older node for an agent of the shared secret: %d %q", code, body)
	}
}

func TestStagedAnswer(t *testing.T) {
	st := &android.Staged{BaseURL: "https://m.example.com", DeviceID: "SER001", Secret: "s3cr3t0123456789", Token: "s3cr3t0123456789"}
	body, err := stagedAnswer(&android.Setup{Staged: st, Configure: "content call x"})
	if err != nil || body != `staged={"baseUrl":"https://m.example.com","deviceId":"SER001","secret":"s3cr3t0123456789",`+
		`"token":"s3cr3t0123456789"}`+"\ncommand=content call x\n" {
		t.Errorf("answer: %q %v", body, err)
	}
	if body, _ := stagedAnswer(&android.Setup{Staged: st}); strings.Contains(body, "command=") {
		t.Errorf("no command: %q", body)
	}
	dst := &android.Staged{BaseURL: "https://m.example.com", DeviceID: "SER001", Secret: "d", Token: "d", Auth: "device"}
	body, err = stagedAnswer(&android.Setup{StagedDevice: dst, ConfigureDevice: "content call d", Staged: st})
	if err != nil || body != `staged_device={"baseUrl":"https://m.example.com","deviceId":"SER001","secret":"d","token":"d",`+
		`"auth":"device"}`+"\ncommand_device=content call d\n"+`staged={"baseUrl":"https://m.example.com","deviceId":"SER001",`+
		`"secret":"s3cr3t0123456789","token":"s3cr3t0123456789"}`+"\n" {
		t.Errorf("device answer: %q %v", body, err)
	}
	st.DeviceID = "it's"
	if _, err := stagedAnswer(&android.Setup{Staged: st}); err == nil {
		t.Error("a quote in the JSON of a single-quoted shell word")
	}
}

type fakeCommander struct {
	sent []string
	args []map[string]any
}

func (f *fakeCommander) Send(udid, requestType string, args map[string]any) (string, error) {
	f.sent = append(f.sent, udid+" "+requestType)
	f.args = append(f.args, args)
	return "CMD-1", nil
}

func (f *fakeCommander) Enrolled(platform, device string) {}

func post(t *testing.T, url, token string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func TestIOSStatusAndRelease(t *testing.T) {
	s, srv := server(t)
	defer srv.Close()
	cmds := &fakeCommander{}
	s.Commands = cmds
	const token, udid = "0123456789abcdef", "00008020-000A1B2C3D4E002E"
	if code, _ := get(t, srv.URL+"/mdm/status?udid="+udid, ""); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
	if code, _ := get(t, srv.URL+"/mdm/status?udid=x;y", token); code != http.StatusBadRequest {
		t.Errorf("bad udid: %d", code)
	}
	code, body := get(t, srv.URL+"/mdm/status?udid="+udid+"&format=shell", token)
	if code != http.StatusOK || string(body) != "udid="+udid+"\nknown=no\nenrolled=no\n" {
		t.Errorf("unknown device: %d %q", code, body)
	}
	if code, _ := post(t, srv.URL+"/mdm/release?udid="+udid, token); code != http.StatusConflict || len(cmds.sent) != 0 {
		t.Errorf("release of a device that is not enrolled: %d %v", code, cmds.sent)
	}
	if err := s.State.Authenticate(udid, "F71X", "iPhone11,8", "18.7.11"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.State.TokenUpdate(udid, nil); err != nil {
		t.Fatal(err)
	}
	code, body = get(t, srv.URL+"/mdm/status?udid="+udid, token)
	if code != http.StatusOK || !strings.Contains(string(body), `"enrolled":"yes"`) || !strings.Contains(string(body), `"product":"iPhone11,8"`) {
		t.Errorf("enrolled device: %d %s", code, body)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	csr, _ := x509.ParseCertificateRequest(der)
	crt, err := s.SCEP.CA.Issue(csr, scep.SubjectPrefix(udid)+"1A2B3C4D", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SCEP.Registry.Record(crt, scep.Identity{UDID: udid, Origin: scep.OriginEnrollment}); err != nil {
		t.Fatal(err)
	}
	code, body = post(t, srv.URL+"/mdm/release?udid="+udid+"&format=shell", token)
	if id, _ := s.SCEP.Registry.Get(scep.SerialOf(crt)); !id.Revoked() || id.Reason != "released" {
		t.Errorf("the identity of the released device is not revoked: %+v", id)
	}
	if code != http.StatusAccepted || !strings.Contains(string(body), "command=CMD-1") ||
		len(cmds.sent) != 1 || cmds.sent[0] != udid+" RemoveProfile" || cmds.args[0]["Identifier"] != "com.example.mdm" {
		t.Errorf("release: %d %q %v %v", code, body, cmds.sent, cmds.args)
	}
	if code, _ := get(t, srv.URL+"/mdm/release?udid="+udid, token); code != http.StatusMethodNotAllowed {
		t.Errorf("release by GET: %d", code)
	}
}

type fakeNodes struct {
	nodes map[string]string
	err   error
	calls []string
}

func (f *fakeNodes) DeviceNode(serial string) (string, bool, error) {
	f.calls = append(f.calls, serial)
	if f.err != nil {
		return "", false, f.err
	}
	node, ok := f.nodes[serial]
	return node, ok, nil
}

func call(t *testing.T, method, url, node string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	req.Header.Set("Authorization", "Bearer 0123456789abcdef")
	if node != "" {
		req.Header.Set(NodeHeader, node)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func TestNodeBinding(t *testing.T) {
	s, srv := server(t)
	defer srv.Close()
	const ownUDID, otherUDID, secret = "00008020-000A1B2C3D4E002E", "00008020-000A1B2C3D4E00FF", "0123456789abcdef0123"
	cmds := &fakeCommander{}
	nodes := &fakeNodes{nodes: map[string]string{ownUDID: "node-a", "SER-A": "node-a", otherUDID: "node-b",
		"SER-B": "node-b", "SER-FREE": ""}}
	s.Commands, s.Nodes = cmds, nodes
	s.Android = &android.Manager{Secret: secret}
	s.Config.EnforceNodeBinding = true
	_ = s.State.SetPushCert("com.apple.mgmt.External.t", "2027")
	if err := s.State.Authenticate(otherUDID, "F71X", "iPhone11,8", "18.7.11"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.State.TokenUpdate(otherUDID, nil); err != nil {
		t.Fatal(err)
	}
	foreign := [][2]string{
		{http.MethodGet, "/mdm/enroll?udid=" + otherUDID}, {http.MethodGet, "/mdm/status?udid=" + otherUDID},
		{http.MethodPost, "/mdm/release?udid=" + otherUDID}, {http.MethodGet, "/android/enroll?serial=SER-B"},
		{http.MethodGet, "/android/status?serial=SER-B"}, {http.MethodGet, "/android/release?serial=SER-B"},
		{http.MethodGet, "/android/release?serial=SER-FREE"}, {http.MethodGet, "/android/release?serial=SER-UNKNOWN"},
	}
	// another node, no node (an older proxy), not a label
	for _, node := range []string{"node-a", "", "Node A"} {
		for _, c := range foreign {
			code, body := call(t, c[0], srv.URL+c[1], node)
			if code != http.StatusForbidden || string(body) != "forbidden\n" {
				t.Errorf("%q %s: %d %q", node, c[1], code, body)
			}
		}
	}
	if len(cmds.sent) != 0 || s.SCEP.Challenges.Pending() != 0 || s.State.Name(otherUDID) != "" {
		t.Errorf("a refused call acted: %v %d", cmds.sent, s.SCEP.Challenges.Pending())
	}
	for _, c := range [][2]string{{http.MethodGet, "/android/release"}, {http.MethodGet, "/mdm/enroll"},
		{http.MethodGet, "/android/release?serial=a;b"}} {
		if code, _ := call(t, c[0], srv.URL+c[1], "node-a"); code != http.StatusBadRequest {
			t.Errorf("%s: %d", c[1], code)
		}
	}
	// the devices of the node
	if code, body := call(t, http.MethodGet, srv.URL+"/android/release?serial=SER-A", "node-a"); code != http.StatusOK ||
		!strings.Contains(string(body), "token:s:"+secret) {
		t.Errorf("release of its own device: %d %q", code, body)
	}
	if code, body := call(t, http.MethodGet, srv.URL+"/mdm/status?udid="+ownUDID+"&format=shell", "node-a"); code != http.StatusOK ||
		!strings.Contains(string(body), "known=no") {
		t.Errorf("status of its own device: %d %q", code, body)
	}
	if code, _ := call(t, http.MethodPost, srv.URL+"/mdm/release?udid="+otherUDID, "node-b"); code != http.StatusAccepted ||
		len(cmds.sent) != 1 {
		t.Errorf("release of its own device: %d %v", code, cmds.sent)
	}
	code, body := call(t, http.MethodGet, srv.URL+"/mdm/enroll?udid="+ownUDID+"&name=iPhone", "node-a")
	if code != http.StatusOK {
		t.Fatalf("enroll of its own device: %d %s", code, body)
	}
	var m map[string]any
	if _, err := plist.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	var challenge string
	for _, p := range m["PayloadContent"].([]any) {
		if pm := p.(map[string]any); pm["PayloadType"] == "com.apple.security.scep" {
			challenge = pm["PayloadContent"].(map[string]any)["Challenge"].(string)
		}
	}
	if g, ok := s.SCEP.Challenges.Take(challenge); !ok || g.UDID != ownUDID || !g.Bound || g.Node != "node-a" ||
		!strings.HasPrefix(g.Subject, scep.SubjectPrefix(ownUDID)) {
		t.Errorf("the challenge is not bound to the device: %+v %v", g, ok)
	}
	// STF does not answer: refused too
	nodes.err = io.ErrUnexpectedEOF
	if code, body := call(t, http.MethodGet, srv.URL+"/android/release?serial=SER-A", "node-a"); code != http.StatusServiceUnavailable ||
		strings.Contains(string(body), secret) {
		t.Errorf("no STF: %d %q", code, body)
	}
}

func TestNodeBindingOff(t *testing.T) {
	s, srv := server(t)
	defer srv.Close()
	nodes := &fakeNodes{nodes: map[string]string{"SER-B": "node-b"}}
	s.Nodes = nodes
	s.Android = &android.Manager{Secret: "0123456789abcdef0123"}
	_ = s.State.SetPushCert("com.apple.mgmt.External.t", "2027")
	for _, path := range []string{"/android/release?serial=SER-B", "/mdm/enroll",
		"/mdm/status?udid=00008020-000A1B2C3D4E00FF"} {
		if code, body := call(t, http.MethodGet, srv.URL+path, "node-a"); code != http.StatusOK {
			t.Errorf("%s: %d %q", path, code, body)
		}
	}
	if len(nodes.calls) != 0 {
		t.Errorf("STF asked without the setting: %v", nodes.calls)
	}
	// without the setting the challenge still signs the identity of the device and its subject, the CSR is not checked
	code, body := call(t, http.MethodGet, srv.URL+"/mdm/enroll?udid=00008020-000A1B2C3D4E00FF", "node-a")
	if code != http.StatusOK {
		t.Fatalf("enroll: %d %s", code, body)
	}
	g, ok := s.SCEP.Challenges.Take(profileChallenge(t, body))
	if !ok || g.Bound || g.UDID != "00008020-000A1B2C3D4E00FF" || g.Node != "node-a" ||
		!strings.HasPrefix(g.Subject, scep.SubjectPrefix("00008020-000A1B2C3D4E00FF")) {
		t.Errorf("the grant without the setting: %+v %v", g, ok)
	}
}

// profileChallenge is the SCEP challenge of an enrollment profile
func profileChallenge(t *testing.T, body []byte) string {
	t.Helper()
	var m map[string]any
	if _, err := plist.Unmarshal(body, &m); err != nil {
		t.Fatal(err)
	}
	for _, p := range m["PayloadContent"].([]any) {
		if pm := p.(map[string]any); pm["PayloadType"] == "com.apple.security.scep" {
			return pm["PayloadContent"].(map[string]any)["Challenge"].(string)
		}
	}
	t.Fatal("no SCEP payload")
	return ""
}
