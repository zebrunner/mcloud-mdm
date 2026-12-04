// Package gateway is the HTTP gateway between the Android agents and Headwind MDM (README.md#per-device-secrets): the
// proxy of MCloud sends the agent paths of Headwind MDM (/hmdm/rest/..., /hmdm/files/...) here instead of to Headwind
// MDM. An agent with its own secret signs every request (X-MCloud-Device, X-MCloud-Signature); the gateway checks it,
// checks that the request is about that device, and forwards it with the signature of the shared secret Headwind MDM
// expects; the configuration it answers is signed with the secret of the device. The shared secret never reaches such
// an agent. A request without the headers (an agent with the shared secret) is forwarded as it is while
// MDM_ANDROID_SHARED_SECRET_ALLOWED is true, except for a device that used its own secret before.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zebrunner/mcloud-mdm/internal/agentauth"
)

// MaxBody bounds the body of a request of an agent and the configuration answered to it.
const MaxBody = 16 << 20

// The kinds of the agent paths.
const (
	kindConfig = "config"
	kindInfo   = "info"
	kindPoll   = "polling"
	kindPush   = "push"
	kindPlugin = "plugin"
	kindFile   = "file"
)

// routes are the paths of the agents (relative to the path of HMDM_PUBLIC_URL), the ones the proxy of MCloud
// publishes; the group is the device number in the path
var routes = []struct {
	kind string
	re   *regexp.Regexp
}{
	{kindConfig, regexp.MustCompile(`^/rest/public/sync/configuration/([^/]+)$`)},
	{kindInfo, regexp.MustCompile(`^/rest/public/sync/info$`)},
	{kindPoll, regexp.MustCompile(`^/rest/notification/polling/([^/]+)$`)},
	{kindPush, regexp.MustCompile(`^/rest/notifications/device/([^/]+)$`)},
	{kindPlugin, regexp.MustCompile(`^/rest/plugins/(?:deviceinfo/deviceinfo/public|deviceinfo/deviceinfo-plugin-settings/device|devicelog/log/list|devicelog/log/rules)/([^/]+)$`)},
	{kindFile, regexp.MustCompile(`^/files/([^/]+)$`)},
}

// serialPattern: the device IDs of the agents (the adb serials of MCloud, android.ValidSerial)
var serialPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{4,64}$`)

// Gateway is the handler of the agent paths under Prefix.
type Gateway struct {
	// Upstream is Headwind MDM (HMDM_URL), Prefix the path of HMDM_PUBLIC_URL ("/hmdm", or empty)
	Upstream *url.URL
	Prefix   string
	Keys     *agentauth.Keys
	Registry *agentauth.Registry
	// Known: a device secret is accepted for the devices of Headwind MDM only
	Known interface {
		Known(serial string) (bool, error)
	}
	Log *slog.Logger

	proxy *httputil.ReverseProxy
}

type ctxKey struct{}

// call is what the gateway decided about a request
type call struct {
	kind   string
	device string
	secret string
	mode   agentauth.Mode
}

// Init prepares the proxy to Headwind MDM.
func (g *Gateway) Init() {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 0
	g.proxy = &httputil.ReverseProxy{
		Rewrite:        g.rewrite,
		ModifyResponse: g.modifyResponse,
		Transport:      transport,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			g.Log.Warn("Headwind MDM did not answer an agent", "path", r.URL.Path, "err", err)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
}

// route is the kind of an agent path under Prefix and its device number (none for a file)
func (g *Gateway) route(path string) (kind, number string, ok bool) {
	rest, found := strings.CutPrefix(path, g.Prefix)
	if !found {
		return "", "", false
	}
	for _, r := range routes {
		if m := r.re.FindStringSubmatch(rest); m != nil {
			if len(m) > 1 {
				number = m[1]
			}
			if r.kind == kindFile {
				number = ""
			}
			return r.kind, number, true
		}
	}
	return "", "", false
}

func (g *Gateway) refuse(w http.ResponseWriter, r *http.Request, code int, reason string, args ...any) {
	g.Log.Warn("agent request refused: "+reason, append([]any{"path", r.URL.Path, "remote", remote(r)}, args...)...)
	http.Error(w, http.StatusText(code), code)
}

// remote is the address of the agent: X-Real-IP of the proxy of MCloud
func remote(r *http.Request) string {
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	return r.RemoteAddr
}

// readBody reads the body (MaxBody at most) and puts it back for the proxy
func readBody(r *http.Request) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	r.Body.Close()
	if err != nil {
		return nil, err
	}
	if len(body) > MaxBody {
		return nil, errors.New("the body is too large")
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return body, nil
}

// infoDevice is the device of the body of /rest/public/sync/info
func infoDevice(body []byte) string {
	var info struct {
		DeviceID string `json:"deviceId"`
	}
	_ = json.Unmarshal(body, &info)
	return info.DeviceID
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	kind, number, ok := g.route(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	c := &call{kind: kind}
	body, err := readBody(r)
	if err != nil {
		g.refuse(w, r, http.StatusRequestEntityTooLarge, "the body is not read", "err", err)
		return
	}
	if kind == kindInfo {
		number = infoDevice(body)
	}
	if device := r.Header.Get(agentauth.HeaderDevice); device != "" {
		if !g.device(w, r, c, device, number, body) {
			return
		}
	} else if !g.legacy(w, r, c, number) {
		return
	}
	g.proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, c)))
}

// device checks the signature of an agent with its own secret and that the request is about its device
func (g *Gateway) device(w http.ResponseWriter, r *http.Request, c *call, device, number string, body []byte) bool {
	if !g.Keys.Enabled() {
		g.refuse(w, r, http.StatusForbidden, "a device secret, MDM_ANDROID_DEVICE_KEY is not set", "device", device)
		return false
	}
	if !serialPattern.MatchString(device) {
		g.refuse(w, r, http.StatusForbidden, "an invalid device")
		return false
	}
	sig, ok := strings.CutPrefix(r.Header.Get(agentauth.HeaderSignature), agentauth.SignaturePrefix)
	if !ok {
		g.refuse(w, r, http.StatusForbidden, "no signature", "device", device)
		return false
	}
	hash := agentauth.BodyHash(body)
	for _, cred := range g.Keys.Secrets(device) {
		if agentauth.Equal(sig, agentauth.RequestSignature(cred.Secret, device, r.Method, r.RequestURI, hash)) {
			c.device, c.secret, c.mode = device, cred.Secret, cred.Mode
			break
		}
	}
	if c.secret == "" {
		g.refuse(w, r, http.StatusForbidden, "a wrong signature", "device", device)
		return false
	}
	if c.kind != kindFile && number != device {
		g.refuse(w, r, http.StatusForbidden, "a request about another device", "device", device, "number", number)
		return false
	}
	known, err := g.Known.Known(device)
	if err != nil {
		g.Log.Error("agent request refused: the devices of Headwind MDM are not read", "device", device, "err", err)
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return false
	}
	if !known {
		g.refuse(w, r, http.StatusForbidden, "not a device of the server", "device", device)
		return false
	}
	if err := g.Registry.Seen(device, c.mode, "http"); err != nil {
		g.Log.Error("the registry of the agents not saved", "err", err)
	}
	return true
}

// legacy lets an agent with the shared secret through while it is allowed, unless its device used its own secret
func (g *Gateway) legacy(w http.ResponseWriter, r *http.Request, c *call, number string) bool {
	if !g.Keys.SharedAllowed {
		g.refuse(w, r, http.StatusForbidden, "the shared secret, MDM_ANDROID_SHARED_SECRET_ALLOWED=false: set the agent up again",
			"number", number)
		return false
	}
	if number != "" && g.Registry.Migrated(number) {
		g.refuse(w, r, http.StatusForbidden, "the shared secret for a device that has its own secret", "number", number)
		return false
	}
	c.mode = agentauth.ModeShared
	// the signature of a configuration request tells an agent with the shared secret (the others are not signed)
	if c.kind == kindConfig && serialPattern.MatchString(number) &&
		agentauth.Equal(r.Header.Get("X-Request-Signature"), agentauth.LegacySignature(g.Keys.Shared+number)) {
		if err := g.Registry.Seen(number, agentauth.ModeShared, "http"); err != nil {
			g.Log.Error("the registry of the agents not saved", "err", err)
		}
	}
	return true
}

// rewrite sends the request to Headwind MDM without the prefix; a request of an agent with its own secret gets the
// signature of the shared secret instead of its headers
func (g *Gateway) rewrite(pr *httputil.ProxyRequest) {
	c, _ := pr.In.Context().Value(ctxKey{}).(*call)
	in := pr.In.URL
	pr.Out.URL.Scheme, pr.Out.URL.Host = g.Upstream.Scheme, g.Upstream.Host
	pr.Out.URL.Path = strings.TrimPrefix(in.Path, g.Prefix)
	pr.Out.URL.RawPath = ""
	if in.RawPath != "" {
		pr.Out.URL.RawPath = strings.TrimPrefix(in.RawPath, g.Prefix)
	}
	pr.Out.URL.RawQuery = in.RawQuery
	pr.Out.Host = pr.In.Host
	// the headers the proxy of MCloud set (the ones of the client are overwritten there)
	for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Proto", "X-Real-IP"} {
		if v := pr.In.Header.Get(h); v != "" {
			pr.Out.Header.Set(h, v)
		}
	}
	if c == nil || c.secret == "" {
		return
	}
	pr.Out.Header.Del(agentauth.HeaderDevice)
	pr.Out.Header.Del(agentauth.HeaderSignature)
	pr.Out.Header.Del("X-Request-Signature")
	shared := g.Keys.Shared
	switch c.kind {
	case kindConfig:
		pr.Out.Header.Set("X-Request-Signature", agentauth.LegacySignature(shared+c.device))
		// the configuration is signed as it is: no compression
		pr.Out.Header.Del("Accept-Encoding")
	case kindPoll:
		pr.Out.Header.Set("X-Request-Signature", agentauth.LegacySignature(shared+pr.Out.URL.Path))
	case kindFile:
		file := strings.TrimPrefix(pr.Out.URL.Path, "/files/")
		pr.Out.Header.Set("X-Request-Signature", agentauth.LegacySignature(shared+file))
	}
}

// modifyResponse signs the configuration for an agent with its own secret
func (g *Gateway) modifyResponse(resp *http.Response) error {
	c, _ := resp.Request.Context().Value(ctxKey{}).(*call)
	if c == nil || c.secret == "" {
		return nil
	}
	if c.kind != kindConfig {
		resp.Header.Del("X-Response-Signature")
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	resp.Body.Close()
	if err != nil {
		return err
	}
	if len(body) > MaxBody {
		return errors.New("the configuration is too large")
	}
	resp.Header.Del("X-Response-Signature")
	if data, ok := agentauth.ConfigData(body); ok && resp.StatusCode == http.StatusOK && resp.Header.Get("Content-Encoding") == "" {
		resp.Header.Set("X-Response-Signature", agentauth.ConfigSignature(c.secret, c.device, data))
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

// KnownFromHeadwind is the cache of the devices of Headwind MDM for Known.
func KnownFromHeadwind(list func() ([]string, error)) *agentauth.Known {
	return &agentauth.Known{List: list, TTL: time.Minute, MinRefresh: 10 * time.Second}
}
