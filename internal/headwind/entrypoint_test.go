package headwind

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// the default admin password of the MQTT broker built into Headwind MDM (NotificationMqttConfigModule)
const defaultMQTTAdminPassword = "dd3V5YDkrX"

// the downloads of the entrypoint of the image (the web application, the files of testdata/hmdm_init.en.sql) by the
// name of the file: the content the fake server of wget gives
var downloads = map[string]string{
	"hmdm-5.41.1-os.war": "the web application",
	"hmdm-6.40-os.apk":   "the agent",
	"pager-1.02.apk":     "the pager",
}

// sha256Hex <content>
func sha256Hex(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// fakeWget: wget of the image, -O <file> <url> copies <server>/<name of the url>; every call goes into <calls>
const fakeWget = `#!/bin/sh
out=""; url=""
while test $# -gt 0; do
  case "$1" in -O) out="$2"; shift ;; -*) ;; *) url="$1" ;; esac
  shift
done
echo "$url" >> "$FAKE_WGET_CALLS"
cp "$FAKE_WGET_SERVER/$(basename "$url")" "$out" 2> /dev/null || { rm -f "$out"; exit 8; }
`

// entrypointRun: a run of android/hmdm-entrypoint.sh in a temporary dir: the tomcat dir of the image, the sums of
// the downloads and the fake server of wget
type entrypointRun struct {
	dir, tomcat, sums, server string
}

func newEntrypointRun(t *testing.T) *entrypointRun {
	t.Helper()
	dir := t.TempDir()
	r := &entrypointRun{dir: dir, tomcat: filepath.Join(dir, "tomcat"), sums: filepath.Join(dir, "hmdm.sha256"),
		server: filepath.Join(dir, "server")}
	lines := ""
	for name, content := range downloads {
		writeFile(t, filepath.Join(r.server, name), content)
		lines += fmt.Sprintf("%s  %s\n", sha256Hex(content), name)
	}
	writeFile(t, r.sums, lines)
	writeFile(t, filepath.Join(dir, "bin", "wget"), fakeWget)
	if err := os.Chmod(filepath.Join(dir, "bin", "wget"), 0o755); err != nil {
		t.Fatal(err)
	}
	return r
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readFile(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "<missing>"
	}
	return string(raw)
}

// calls: the URLs wget fetched
func (r *entrypointRun) calls() string {
	raw, _ := os.ReadFile(filepath.Join(r.dir, "wget-calls"))
	return string(raw)
}

// run runs the entrypoint with env (an empty value removes a variable of entrypointEnv); the context it writes (empty
// when it fails), its output and whether it succeeded
func (r *entrypointRun) run(t *testing.T, env map[string]string) (string, string, bool) {
	t.Helper()
	context := filepath.Join(r.dir, "localhost")
	next := filepath.Join(r.dir, "next.sh")
	writeFile(t, next, "#!/bin/sh\necho next\n")
	if err := os.Chmod(next, 0o755); err != nil {
		t.Fatal(err)
	}
	template, err := filepath.Abs("testdata/context_template.xml")
	if err != nil {
		t.Fatal(err)
	}
	sql, err := filepath.Abs("testdata")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "../../android/hmdm-entrypoint.sh")
	cmd.Env = []string{"PATH=" + filepath.Join(r.dir, "bin") + ":" + os.Getenv("PATH"), "HMDM_ENTRYPOINT_TEMPLATE=" + template,
		"HMDM_ENTRYPOINT_CONTEXT=" + context, "HMDM_ENTRYPOINT_NEXT=" + next, "HMDM_ENTRYPOINT_TOMCAT=" + r.tomcat,
		"HMDM_ENTRYPOINT_SQL=" + sql, "HMDM_SHA256_FILE=" + r.sums, "FAKE_WGET_SERVER=" + r.server,
		"FAKE_WGET_CALLS=" + filepath.Join(r.dir, "wget-calls")}
	for k, v := range env {
		if v != "" {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	out, err := cmd.CombinedOutput()
	raw, _ := os.ReadFile(filepath.Join(context, "ROOT.xml"))
	return string(raw), string(out), err == nil
}

// runEntrypoint runs android/hmdm-entrypoint.sh on the template of testdata with env in a new temporary dir
func runEntrypoint(t *testing.T, env map[string]string) (string, string, bool) {
	t.Helper()
	return newEntrypointRun(t).run(t, env)
}

func entrypointEnv() map[string]string {
	return map[string]string{
		"HMDM_PUBLIC_URL": "https://mcloud.example.com/hmdm", "SHARED_SECRET": "s3cr3t0123456789abcd",
		"SQL_HOST": "postgres", "SQL_BASE": "hmdm", "SQL_USER": "hmdm", "SQL_PASS": "pass",
		"HMDM_MQTT_ADMIN_PASSWORD": "Adm1nPassw0rdOfTheBroker",
		"HMDM_URL":                 "https://h-mdm.com/files/hmdm-5.41.1-os.war", "CLIENT_VERSION": "6.40", "HMDM_VARIANT": "os",
	}
}

// withEnv: entrypointEnv with the values of extra
func withEnv(extra map[string]string) map[string]string {
	env := entrypointEnv()
	for k, v := range extra {
		env[k] = v
	}
	return env
}

func TestEntrypointFetchesTheDownloadsOfTheImageChecked(t *testing.T) {
	r := newEntrypointRun(t)
	_, out, ok := r.run(t, entrypointEnv())
	if !ok || !strings.Contains(out, "next") {
		t.Fatalf("the entrypoint failed: %s", out)
	}
	for path, want := range map[string]string{
		"work/cache/hmdm-5.41.1-os.war": "the web application",
		"work/files/hmdm-6.40-os.apk":   "the agent",
		"work/files/pager-1.02.apk":     "the pager",
	} {
		if got := readFile(filepath.Join(r.tomcat, path)); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	want := "https://h-mdm.com/files/hmdm-5.41.1-os.war\nhttps://h-mdm.com/files/hmdm-6.40-os.apk\n" +
		"https://h-mdm.com/files/pager-1.02.apk\n"
	if r.calls() != want {
		t.Errorf("wget fetched %q, want %q", r.calls(), want)
	}
	// the next start keeps the checked files
	if _, out, ok := r.run(t, entrypointEnv()); !ok || r.calls() != want {
		t.Errorf("the second start fetched again: %q (%s)", r.calls(), out)
	}
}

func TestEntrypointRefusesADownloadOfAnotherContent(t *testing.T) {
	for _, name := range []string{"hmdm-5.41.1-os.war", "pager-1.02.apk"} {
		r := newEntrypointRun(t)
		writeFile(t, filepath.Join(r.server, name), "another content")
		_, out, ok := r.run(t, entrypointEnv())
		if ok || strings.Contains(out, "next") {
			t.Errorf("%s: the entrypoint went on: %s", name, out)
		}
		if !strings.Contains(out, "https://h-mdm.com/files/"+name+" has the SHA-256 "+sha256Hex("another content")) {
			t.Errorf("%s: the reason is not logged: %s", name, out)
		}
		dir := "work/files"
		if strings.HasSuffix(name, ".war") {
			dir = "work/cache"
		}
		for _, file := range []string{name, name + ".download"} {
			if _, err := os.Stat(filepath.Join(r.tomcat, dir, file)); err == nil {
				t.Errorf("%s: %s is kept", name, file)
			}
		}
	}
}

func TestEntrypointRefusesADownloadWithoutItsSum(t *testing.T) {
	r := newEntrypointRun(t)
	sums := readFile(r.sums)
	lines := []string{}
	for _, line := range strings.Split(strings.TrimSpace(sums), "\n") {
		if !strings.HasSuffix(line, "pager-1.02.apk") {
			lines = append(lines, line)
		}
	}
	writeFile(t, r.sums, strings.Join(lines, "\n")+"\n")
	_, out, ok := r.run(t, entrypointEnv())
	if ok || !strings.Contains(out, "no SHA-256 of pager-1.02.apk in "+r.sums) || strings.Contains(out, "next") {
		t.Fatalf("a download without its sum is accepted: %s", out)
	}
	if strings.Contains(r.calls(), "pager") {
		t.Errorf("a download without its sum is fetched: %s", r.calls())
	}
}

func TestEntrypointReplacesTheFilesOfAnotherContent(t *testing.T) {
	r := newEntrypointRun(t)
	writeFile(t, filepath.Join(r.tomcat, "work/cache/hmdm-5.41.1-os.war"), "an old download")
	writeFile(t, filepath.Join(r.tomcat, "work/files/hmdm-6.40-os.apk"), "an old download")
	writeFile(t, filepath.Join(r.tomcat, "webapps/ROOT.war"), "an old download")
	writeFile(t, filepath.Join(r.tomcat, "webapps/ROOT/index.html"), "deployed")
	writeFile(t, filepath.Join(r.tomcat, "work/files/hmdm_web_update_manifest.txt"), "/usr/local/tomcat/work/files/new.war")
	_, out, ok := r.run(t, entrypointEnv())
	if !ok {
		t.Fatalf("the entrypoint failed: %s", out)
	}
	if got := readFile(filepath.Join(r.tomcat, "work/cache/hmdm-5.41.1-os.war")); got != "the web application" {
		t.Errorf("the cached web application of another content is kept: %q", got)
	}
	if got := readFile(filepath.Join(r.tomcat, "work/files/hmdm-6.40-os.apk")); got != "the agent" {
		t.Errorf("the file of another content is kept: %q", got)
	}
	for _, gone := range []string{"webapps/ROOT.war", "webapps/ROOT", "work/files/hmdm_web_update_manifest.txt"} {
		if _, err := os.Stat(filepath.Join(r.tomcat, gone)); err == nil {
			t.Errorf("%s is kept: %s", gone, out)
		}
	}
	for _, want := range []string{"ROOT.war is not the web application of HMDM_URL", "the update of the web panel is not applied"} {
		if !strings.Contains(out, want) {
			t.Errorf("not logged: %s\n%s", want, out)
		}
	}
	// the checked web application is kept
	writeFile(t, filepath.Join(r.tomcat, "webapps/ROOT.war"), "the web application")
	if _, out, ok := r.run(t, entrypointEnv()); !ok || readFile(filepath.Join(r.tomcat, "webapps/ROOT.war")) != "the web application" {
		t.Errorf("the checked ROOT.war is not kept: %s", out)
	}
}

func TestEntrypointRefusesWhatSkipsTheCheck(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"FORCE_RECONFIGURE": withEnv(map[string]string{"FORCE_RECONFIGURE": "true"}),
		"no HMDM_URL":       withEnv(map[string]string{"HMDM_URL": ""}),
		"no sums":           withEnv(map[string]string{"HMDM_SHA256_FILE": "/nonexistent/hmdm.sha256"}),
	} {
		r := newEntrypointRun(t)
		cmdEnv := env
		if path, ok := env["HMDM_SHA256_FILE"]; ok {
			// the variable of run is replaced by the one of the case
			r.sums = path
			delete(cmdEnv, "HMDM_SHA256_FILE")
		}
		_, out, ok := r.run(t, cmdEnv)
		if ok || strings.Contains(out, "next") || r.calls() != "" {
			t.Errorf("%s: the entrypoint went on: %s", name, out)
		}
	}
}

func TestEntrypointWritesTheMQTTAdminPassword(t *testing.T) {
	ctx, out, ok := runEntrypoint(t, entrypointEnv())
	if !ok {
		t.Fatalf("the entrypoint failed: %s", out)
	}
	for _, want := range []string{
		`<Parameter name="mqtt.auth" value="1"/>`,
		`<Parameter name="mqtt.admin.password" value="Adm1nPassw0rdOfTheBroker"/>`,
		`<Parameter name="secure.enrollment" value="1"/>`,
		`<Parameter name="base.url" value="https://mcloud.example.com/hmdm"/>`,
		`<Parameter name="hash.secret" value="s3cr3t0123456789abcd"/>`,
	} {
		if !strings.Contains(ctx, want) {
			t.Errorf("the context has no %s:\n%s", want, ctx)
		}
	}
	if strings.Count(ctx, `name="mqtt.admin.password"`) != 1 {
		t.Errorf("one mqtt.admin.password expected:\n%s", ctx)
	}
	if strings.Contains(out, "Adm1nPassw0rdOfTheBroker") || strings.Contains(ctx, defaultMQTTAdminPassword) {
		t.Errorf("the password is logged or the default one is there: %s", out)
	}
	if !strings.Contains(out, "next") {
		t.Errorf("the entrypoint of the image did not run: %s", out)
	}
}

func TestEntrypointRefusesNoOrAWeakMQTTAdminPassword(t *testing.T) {
	for name, password := range map[string]string{"empty": "", "short": "abc123", "not alphanumeric": "abcdefgh|ijklmnop1"} {
		env := entrypointEnv()
		env["HMDM_MQTT_ADMIN_PASSWORD"] = password
		ctx, out, ok := runEntrypoint(t, env)
		if ok || ctx != "" || strings.Contains(out, "next") {
			t.Errorf("%s: the entrypoint went on (%s)", name, out)
		}
	}
}

func TestEntrypointRefusesATemplateWithoutMQTTAuth(t *testing.T) {
	raw, err := os.ReadFile("testdata/context_template.xml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	template := filepath.Join(dir, "template.xml")
	if err := os.WriteFile(template, []byte(strings.ReplaceAll(string(raw), `name="mqtt.auth"`, `name="mqtt.other"`)), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", "../../android/hmdm-entrypoint.sh")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HMDM_ENTRYPOINT_TEMPLATE=" + template,
		"HMDM_ENTRYPOINT_CONTEXT=" + filepath.Join(dir, "localhost"), "HMDM_ENTRYPOINT_NEXT=/bin/true",
		"HMDM_SHA256_FILE=" + newEntrypointRun(t).sums}
	for k, v := range entrypointEnv() {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "mqtt.auth is not in") {
		t.Fatalf("a template without mqtt.auth is accepted: %s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "localhost", "ROOT.xml")); err == nil {
		t.Fatal("a context without the admin password of the broker is written")
	}
}
