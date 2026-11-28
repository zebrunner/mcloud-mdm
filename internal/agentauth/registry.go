package agentauth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Seen is how an agent authenticated last.
type Seen struct {
	Serial string `json:"serial"`
	// Mode of the last request or MQTT connection that authenticated
	Mode       Mode   `json:"mode"`
	Via        string `json:"via,omitempty"`
	LastSeenAt string `json:"last_seen_at,omitempty"`
	// DeviceSince is the first time the agent used its own secret: the shared secret is refused for it since then
	DeviceSince string `json:"device_since,omitempty"`
}

// Registry remembers how each agent authenticated (a JSON file of the data directory): an agent that used its own
// secret once never gets in with the shared secret again (no downgrade by whoever has the shared secret), and the
// status shows the agents still on the shared secret.
type Registry struct {
	path string
	Now  func() time.Time

	mu      sync.Mutex
	devices map[string]*Seen
	forget  []func(serial string)
}

// OpenRegistry reads the registry of the file, a new one when there is none.
func OpenRegistry(path string) (*Registry, error) {
	r := &Registry{path: path, devices: map[string]*Seen{}}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Seen
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	for _, s := range list {
		if s != nil && s.Serial != "" {
			r.devices[s.Serial] = s
		}
	}
	return r, nil
}

func (r *Registry) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// save writes the file atomically; the caller holds mu
func (r *Registry) save() error {
	if r.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(r.list(), "", "  ")
	if err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}

func (r *Registry) list() []Seen {
	out := make([]Seen, 0, len(r.devices))
	for _, s := range r.devices {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Serial < out[j].Serial })
	return out
}

// Seen records an authentication of the agent; the file is written when the mode of the agent changes.
func (r *Registry) Seen(serial string, mode Mode, via string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC().Format(time.RFC3339)
	s, ok := r.devices[serial]
	if !ok {
		s = &Seen{Serial: serial}
		r.devices[serial] = s
	}
	changed := !ok || s.Mode != mode
	s.Mode, s.Via, s.LastSeenAt = mode, via, now
	if mode != ModeShared && s.DeviceSince == "" {
		s.DeviceSince = now
		changed = true
	}
	if changed {
		return r.save()
	}
	return nil
}

// Migrated reports an agent that used its own secret: the shared secret is refused for it.
func (r *Registry) Migrated(serial string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.devices[serial]
	return ok && s.DeviceSince != ""
}

// Get is what the registry knows of the agent.
func (r *Registry) Get(serial string) (Seen, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.devices[serial]
	if !ok {
		return Seen{}, false
	}
	return *s, true
}

// All are the agents of the registry by serial.
func (r *Registry) All() []Seen {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.list()
}

// OnForget registers a function called with the serial of a forgotten agent (the MQTT proxy closes its connection).
func (r *Registry) OnForget(f func(serial string)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.forget = append(r.forget, f)
}

// Forget removes the agent (the device left the server): an agent of the same serial may use the shared secret again.
func (r *Registry) Forget(serial string) error {
	r.mu.Lock()
	_, ok := r.devices[serial]
	delete(r.devices, serial)
	var err error
	if ok {
		err = r.save()
	}
	callbacks := append([]func(string){}, r.forget...)
	r.mu.Unlock()
	for _, f := range callbacks {
		f(serial)
	}
	return err
}

// Sequence numbers the signed pushes: the time in milliseconds, always above the last number (a file of the data
// directory keeps it over restarts and a clock that goes back). The agent accepts a push with a number above the last
// one it accepted only: an old or replayed push is refused.
type Sequence struct {
	path string
	Now  func() time.Time

	mu   sync.Mutex
	last int64
}

// OpenSequence reads the last number of the file.
func OpenSequence(path string) (*Sequence, error) {
	s := &Sequence{path: path}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if s.last, err = strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err != nil {
		return nil, err
	}
	return s, nil
}

// Next is the next number, written to the file before it is used.
func (s *Sequence) Next() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	next := now.UnixMilli()
	if next <= s.last {
		next = s.last + 1
	}
	if s.path != "" {
		tmp := s.path + ".tmp"
		if err := os.WriteFile(tmp, []byte(strconv.FormatInt(next, 10)+"\n"), 0o600); err != nil {
			return 0, err
		}
		if err := os.Rename(tmp, s.path); err != nil {
			return 0, err
		}
	}
	s.last = next
	return next, nil
}

// RegistryPath is the file of the registry in the data directory.
func RegistryPath(dataDir string) string { return filepath.Join(dataDir, "android-agents.json") }

// SequencePath is the file of the last push number.
func SequencePath(dataDir string) string { return filepath.Join(dataDir, "android-push-seq") }
