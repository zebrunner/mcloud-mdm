// mcloud-mdm is the MDM service of MCloud next to NanoHUB: SCEP of the device identities with one-time challenges,
// the enrollment profile of the agents, the admin UI and the webhook of NanoHUB (README.md).
package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zebrunner/mcloud-mdm/internal/admin"
	"github.com/zebrunner/mcloud-mdm/internal/agentauth"
	"github.com/zebrunner/mcloud-mdm/internal/android"
	"github.com/zebrunner/mcloud-mdm/internal/config"
	"github.com/zebrunner/mcloud-mdm/internal/device"
	"github.com/zebrunner/mcloud-mdm/internal/gateway"
	"github.com/zebrunner/mcloud-mdm/internal/headwind"
	"github.com/zebrunner/mcloud-mdm/internal/mqttproxy"
	"github.com/zebrunner/mcloud-mdm/internal/nanohub"
	"github.com/zebrunner/mcloud-mdm/internal/scep"
	"github.com/zebrunner/mcloud-mdm/internal/state"
	"github.com/zebrunner/mcloud-mdm/internal/stf"
)

// version is set by the build of the image (-ldflags "-X main.version=<tag>")
var version = "dev"

// banner is the first log line of the service (CONVENTIONS.md#terminal-output): the heavy line, the service, its
// version and the facts, separated by middle dots
func banner(service, ver string, facts ...string) string {
	return strings.Join(append([]string{"\u2501\u2501 " + service + " " + ver}, facts...), " \u00b7 ")
}

func main() {
	healthcheck := flag.Bool("healthcheck", false, "check the health endpoint of the device listener and exit (the HEALTHCHECK of the image)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	androidAgents := flag.Bool("android-agents", false, "print how the Android agents authenticate (the running "+
		"service, its admin listener) and exit: the doctor of MCloud")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	cfg, err := config.Load(os.Getenv)
	if *healthcheck {
		os.Exit(check(cfg))
	}
	if *androidAgents {
		os.Exit(printAgents(cfg, os.Stdout))
	}
	if err != nil {
		log := slog.New(slog.NewTextHandler(os.Stderr, nil))
		log.Info(banner("mcloud-mdm", version))
		for _, line := range strings.Split(err.Error(), "\n") {
			log.Error("invalid configuration", "problem", line)
		}
		// a restart does not fix the configuration (CONVENTIONS.md#exit-codes)
		os.Exit(0)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	log.Info(banner("mcloud-mdm", version, "device listener "+cfg.DeviceListen))
	if err := run(cfg, log); err != nil {
		log.Error("mcloud-mdm stopped", "err", err)
		os.Exit(1)
	}
}

// check returns 0 when /healthz of the device listener answers
func check(cfg *config.Config) int {
	addr := ":8080"
	if cfg != nil {
		addr = cfg.DeviceListen
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 1
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// printAgents prints the summary of the Android agents of the running service (GET /api/android/agents of its admin
// listener): the first line counts them by secret, the next ones list the agents to enroll again
func printAgents(cfg *config.Config, w io.Writer) int {
	if cfg == nil || cfg.AdminToken == "" {
		fmt.Fprintln(w, "android agents: no configuration (MDM_ADMIN_TOKEN)")
		return 1
	}
	_, port, err := net.SplitHostPort(cfg.AdminListen)
	if err != nil {
		fmt.Fprintln(w, "android agents: MDM_ADMIN_LISTEN", err)
		return 1
	}
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/api/android/agents", nil)
	req.Header.Set("Authorization", "Bearer "+cfg.AdminToken)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		fmt.Fprintln(w, "android agents: mcloud-mdm does not answer:", err)
		return 1
	}
	defer resp.Body.Close()
	var sum admin.AgentsSummary
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&sum) != nil {
		fmt.Fprintln(w, "android agents: not read, HTTP", resp.StatusCode)
		return 1
	}
	key, shared := "MDM_ANDROID_DEVICE_KEY set", "the shared secret allowed"
	if !sum.DeviceKey {
		key = "no MDM_ANDROID_DEVICE_KEY"
	}
	if !sum.SharedAllowed {
		shared = "the shared secret refused"
	}
	fmt.Fprintf(w, "android agents: %d device secret, %d previous device key, %d shared secret, %d not seen (%s, %s)\n",
		sum.Counts["device"], sum.Counts["device-previous"], sum.Counts["shared"], sum.Counts["unknown"], key, shared)
	for _, d := range sum.NeedSetup {
		fmt.Fprintf(w, "%s %s agent=%s seen=%s\n", d.Serial, d.Auth, d.Agent, d.AuthSeenAt)
	}
	return 0
}

func run(cfg *config.Config, log *slog.Logger) error {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	ca, created, err := scep.LoadOrCreateCA(filepath.Join(cfg.DataDir, "scep"), cfg.OrgName)
	if err != nil {
		return fmt.Errorf("SCEP CA: %w", err)
	}
	if created {
		log.Info("SCEP CA created: give its certificate to NanoHUB (-ca)", "path", filepath.Join(cfg.DataDir, "scep", "ca.pem"))
	}
	st, err := state.Open(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	reg, err := scep.OpenRegistry(filepath.Join(cfg.DataDir, "identities.json"))
	if err != nil {
		return fmt.Errorf("the registry of the device identities: %w", err)
	}
	log.Info("the registry of the device identities: renewals of identities it knows only", "since", reg.Since().Format(time.RFC3339),
		"identities", len(reg.List()))
	scepServer := &scep.Server{CA: ca, Challenges: scep.NewChallenges(cfg.ChallengeTTL), Days: cfg.CertDays,
		Log: log.With("unit", "scep"), Registry: reg, Enrolled: st.Enrolled}
	dev, err := device.New(cfg, scepServer, st, log.With("unit", "device"))
	if err != nil {
		return err
	}
	adm := &admin.Server{Config: cfg, NanoHUB: nanohub.New(cfg.NanoHUBURL, cfg.NanoHUBKey), State: st,
		Log: log.With("unit", "admin"), AnswerTimeout: 30 * time.Second, RefreshDelay: 3 * time.Second, Identities: reg}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.STFURL != "" {
		adm.STF = stf.New(cfg.STFURL, cfg.STFToken)
		dev.Nodes = adm.STF
		go syncNodes(ctx, adm.STF, reg, log.With("unit", "identities"), nodeSyncInterval)
	}
	if cfg.EnforceNodeBinding {
		log.Info("MDM_ENFORCE_NODE_BINDING: the nodes act on the MDM of their own devices only (STF, " + device.NodeHeader + ")")
	} else {
		log.Warn("MDM_ENFORCE_NODE_BINDING=false: every node may enroll, rename and release every device and gets the " +
			"secrets of every Android agent; set it to true (README.md#node-binding)")
	}
	dev.Commands = adm
	if cfg.HeadwindURL != "" {
		mgr := &android.Manager{HW: headwind.New(cfg.HeadwindURL, cfg.HeadwindLogin, cfg.HeadwindPassword),
			PublicURL: cfg.HeadwindPublicURL, Secret: cfg.HeadwindSecret, MQTTPort: cfg.HeadwindMQTTPort,
			Pins: cfg.HeadwindTLSPins, FRPAccounts: cfg.AndroidFRPAccounts}
		if cfg.HeadwindTLSCAFile != "" {
			raw, err := os.ReadFile(cfg.HeadwindTLSCAFile)
			if err != nil {
				return err
			}
			block, _ := pem.Decode(raw)
			if block == nil || block.Type != "CERTIFICATE" {
				return fmt.Errorf("HMDM_TLS_CA_FILE %s: no PEM certificate", cfg.HeadwindTLSCAFile)
			}
			mgr.CA = block.Bytes
		}
		if strings.HasPrefix(cfg.HeadwindPublicURL, "http://") {
			log.Warn("HMDM_PUBLIC_URL is plain http: the API and MQTT of the agents are not encrypted, a lab only")
		}
		if cfg.AndroidLegacySetup {
			log.Warn("MDM_ANDROID_LEGACY_SETUP=true: the nodes also get the setup and the release of the agents with a " +
				"secret in their arguments, which every process of the shell uid of the device reads (the remote debug " +
				"too); set it to false once no Android 8 device or agent without the staged setup is left (README.md#android)")
		} else {
			log.Info("MDM_ANDROID_LEGACY_SETUP=false: the nodes get the staged setup of the agents only, the secret in no command line")
		}
		if !cfg.AndroidSharedOff {
			log.Warn("MDM_ANDROID_SHARED_SECRET_ALLOWED=true: the agents not yet on the secret of their device keep the " +
				"shared secret of every agent; set it to false once none is left (mcloud-mdm -android-agents, " +
				"README.md#per-device-secrets)")
		}
		dev.Android, adm.Android = mgr, mgr
		// Headwind MDM may start later: the problem is reported, Android works once it answers
		if err := mgr.HW.Ping(); err != nil {
			log.Warn("Headwind MDM does not answer yet", "url", cfg.HeadwindURL, "err", err)
		}
		closeProxy, err := agents(ctx, cfg, mgr, dev, log)
		if err != nil {
			return err
		}
		defer closeProxy()
	}
	// the repeated jobs of the admin UI (a nightly reboot), after the platforms are set up
	go adm.RunSchedules(ctx, time.Minute)

	servers := []*http.Server{
		{Addr: cfg.DeviceListen, Handler: dev.Handler(), ReadHeaderTimeout: 10 * time.Second},
		{Addr: cfg.AdminListen, Handler: adm.Handler(), ReadHeaderTimeout: 10 * time.Second},
	}
	errs := make(chan error, len(servers))
	for _, srv := range servers {
		go func(srv *http.Server) {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs <- fmt.Errorf("%s: %w", srv.Addr, err)
			}
		}(srv)
	}
	log.Info("mcloud-mdm started", "version", version, "device", cfg.DeviceListen, "admin", cfg.AdminListen,
		"public", cfg.PublicURL, "scep", cfg.SCEPURL, "nanohub", cfg.NanoHUBURL, "headwind", cfg.HeadwindURL)

	select {
	case err = <-errs:
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdown)
	}
	return err
}

// agents sets up the secrets of the Android agents (README.md#per-device-secrets): the gateway of their requests on
// the device listener and the MQTT proxy; it returns the function that closes the proxy
func agents(ctx context.Context, cfg *config.Config, mgr *android.Manager, dev *device.Server, log *slog.Logger) (func(), error) {
	keys := &agentauth.Keys{Device: cfg.AndroidDeviceKey, Previous: cfg.AndroidDeviceKeyPrevious, Shared: cfg.HeadwindSecret,
		SharedAllowed: !cfg.AndroidSharedOff}
	registry, err := agentauth.OpenRegistry(agentauth.RegistryPath(cfg.DataDir))
	if err != nil {
		return nil, fmt.Errorf("the registry of the Android agents: %w", err)
	}
	seq, err := agentauth.OpenSequence(agentauth.SequencePath(cfg.DataDir))
	if err != nil {
		return nil, fmt.Errorf("the push numbers of the Android agents: %w", err)
	}
	known := gateway.KnownFromHeadwind(func() ([]string, error) {
		list, err := mgr.HW.Devices()
		numbers := make([]string, 0, len(list))
		for _, d := range list {
			numbers = append(numbers, d.Number)
		}
		return numbers, err
	})
	mgr.Keys, mgr.Agents, mgr.Known = keys, registry, known
	upstream, err := url.Parse(cfg.HeadwindURL)
	if err != nil {
		return nil, err
	}
	prefix := ""
	if u, err := url.Parse(cfg.HeadwindPublicURL); err == nil {
		prefix = strings.TrimRight(u.Path, "/")
	}
	gw := &gateway.Gateway{Upstream: upstream, Prefix: prefix, Keys: keys, Registry: registry, Known: known,
		Log: log.With("unit", "gateway")}
	gw.Init()
	dev.Gateway, dev.GatewayPrefix = gw, prefix
	switch {
	case keys.Enabled() && keys.SharedAllowed:
		log.Info("MDM_ANDROID_DEVICE_KEY: the agents 6.40.2-mcloud+ get the secret of their device at their setup, the "+
			"others keep the shared secret (MDM_ANDROID_SHARED_SECRET_ALLOWED=true)", "previous_key", keys.Previous != "")
	case keys.Enabled():
		log.Info("MDM_ANDROID_SHARED_SECRET_ALLOWED=false: every agent needs the secret of its device", "previous_key", keys.Previous != "")
	default:
		log.Warn("MDM_ANDROID_DEVICE_KEY is not set: every Android agent has the shared secret of Headwind MDM")
	}
	if cfg.AndroidMQTTListen == "" {
		return func() {}, nil
	}
	l, err := net.Listen("tcp", cfg.AndroidMQTTListen)
	if err != nil {
		return nil, fmt.Errorf("MDM_ANDROID_MQTT_LISTEN: %w", err)
	}
	proxy := &mqttproxy.Proxy{Broker: cfg.HeadwindMQTTBroker, Keys: keys, Registry: registry, Sequence: seq, Known: known,
		Log: log.With("unit", "mqtt")}
	go func() {
		if err := proxy.Serve(l); err != nil && ctx.Err() == nil {
			log.Error("the MQTT proxy of the agents stopped", "err", err)
		}
	}()
	log.Info("the MQTT proxy of the agents", "listen", cfg.AndroidMQTTListen, "broker", cfg.HeadwindMQTTBroker)
	return func() { _ = l.Close() }, nil
}

// nodeSyncInterval: how often the revocations of the nodes of STF are read
const nodeSyncInterval = 5 * time.Minute

// syncNodes revokes the device identities of the nodes STF revoked or deleted, at the start and every interval; a
// failure of STF (e.g. an access token that is not of an admin) is logged, nothing is revoked then
func syncNodes(ctx context.Context, client *stf.Client, reg *scep.Registry, log *slog.Logger, interval time.Duration) {
	failing := false
	for {
		nodes, err := client.Nodes()
		switch {
		case err != nil && !failing:
			failing = true
			log.Warn("the nodes of STF are not read: the identities of revoked nodes are not revoked (MDM_STF_TOKEN of an admin)", "err", err)
		case err == nil:
			if failing {
				log.Info("the nodes of STF are read again")
			}
			failing = false
			status := make([]scep.NodeStatus, 0, len(nodes))
			for _, n := range nodes {
				ns := scep.NodeStatus{Label: n.Label, Revoked: n.Status == "revoked"}
				if t, err := time.Parse(time.RFC3339, n.RevokedAt); err == nil {
					ns.RevokedAt = t
				} else if ns.Revoked {
					// a revoked node of an unknown time: all of its identities
					ns.RevokedAt = time.Now()
				}
				status = append(status, ns)
			}
			revoked, err := reg.RevokeNodes(status)
			for _, id := range revoked {
				log.Info("device identity revoked", "serial", id.Serial, "udid", id.UDID, "node", id.Node, "reason", id.Reason)
			}
			if err != nil {
				log.Error("the identities of the revoked nodes", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}
