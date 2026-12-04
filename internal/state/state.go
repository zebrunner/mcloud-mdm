// Package state keeps what the admin UI shows: the commands with the reports of the devices, the check-in events and
// the devices, from the webhook of NanoHUB; it is a JSON file of the data directory (mode 600: it has the unlock
// tokens of the devices).
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Limits of the history kept
const (
	MaxCommands = 500
	MaxEvents   = 500
)

// Command is a command sent to a device and its report.
type Command struct {
	UUID       string `json:"uuid"`
	UDID       string `json:"udid"`
	Type       string `json:"type"`
	SentAt     string `json:"sent_at"`
	Status     string `json:"status"`
	AnsweredAt string `json:"answered_at,omitempty"`
	Args       any    `json:"args,omitempty"`
	Report     any    `json:"report,omitempty"`
	Enqueue    any    `json:"enqueue,omitempty"`
}

// Event is a check-in or a report of a device.
type Event struct {
	At     string `json:"at"`
	UDID   string `json:"udid"`
	Event  string `json:"event"`
	Detail any    `json:"detail,omitempty"`
}

// Device is an enrollment seen by the webhook.
type Device struct {
	UDID string `json:"udid"`
	// Name is the name of the device on its host (the agent sends it with the enrollment profile request)
	Name       string `json:"name,omitempty"`
	Serial     string `json:"serial,omitempty"`
	Product    string `json:"product,omitempty"`
	OSVersion  string `json:"os_version,omitempty"`
	EnrolledAt string `json:"enrolled_at,omitempty"`
	LastSeenAt string `json:"last_seen_at,omitempty"`
	CheckedOut bool   `json:"checked_out"`
	HasUnlock  bool   `json:"unlock_token"`
	ChangedAt  string `json:"enrollment_changed_at,omitempty"`
}

// Data is the content of the file.
type Data struct {
	Commands     []*Command         `json:"commands"`
	Events       []*Event           `json:"events"`
	Devices      map[string]*Device `json:"devices"`
	Topic        string             `json:"topic,omitempty"`
	PushNotAfter string             `json:"push_not_after,omitempty"`
	// the unlock tokens of the devices (ClearPasscode), never shown by the API
	UnlockTokens map[string][]byte `json:"unlock_tokens,omitempty"`
	// Sets are the saved sets of settings of the admin UI
	Sets []*Set `json:"sets,omitempty"`
	// Names are the names of the devices on their hosts, also of the devices not enrolled yet
	Names map[string]string `json:"names,omitempty"`
	// Assigned are the sets of the devices by platform: a device follows its set (the UI shows the differences, a new
	// enrollment applies it)
	Assigned map[string]map[string]string `json:"assigned,omitempty"`
	// Schedules are the repeated jobs
	Schedules []*Schedule `json:"schedules,omitempty"`
}

// Action is a step of a set of settings or of a job: a preset on or off, or a command.
type Action struct {
	// Kind: preset, command or push (iOS: an APNs push only)
	Kind string `json:"kind"`
	// Name: the preset, the request type of iOS (or its entry of the catalog), the command of Android
	Name string `json:"name,omitempty"`
	On   bool   `json:"on,omitempty"`
	// Params: the parameters of an iOS preset, the arguments of an Android command
	Params map[string]string `json:"params,omitempty"`
	// Args: the arguments of an iOS command
	Args map[string]any `json:"args,omitempty"`
}

// Set is a named list of actions of one platform (ios, android).
type Set struct {
	Name      string   `json:"name"`
	Platform  string   `json:"platform"`
	Actions   []Action `json:"actions"`
	UpdatedAt string   `json:"updated_at,omitempty"`
	// Default: a new device of the platform gets the set (assigned and applied at its enrollment); one per platform
	Default bool `json:"default,omitempty"`
}

// Schedule repeats a job: its actions on its devices from StartAt every EveryHours (a nightly reboot, a weekly
// cleanup).
type Schedule struct {
	ID         string   `json:"id"`
	Platform   string   `json:"platform"`
	Title      string   `json:"title"`
	Devices    []string `json:"devices"`
	Actions    []Action `json:"actions"`
	StartAt    string   `json:"start_at"`
	EveryHours int      `json:"every_hours"`
	// FreeOnly waits for each device until nobody uses it in STF, at most WindowMinutes (0: no end)
	FreeOnly      bool   `json:"free_only,omitempty"`
	WindowMinutes int    `json:"window_minutes,omitempty"`
	CreatedAt     string `json:"created_at"`
	// LastRun is the last run that was due (started or skipped), LastJob its job, LastNote why it was skipped
	LastRun  string `json:"last_run,omitempty"`
	LastJob  string `json:"last_job,omitempty"`
	LastNote string `json:"last_note,omitempty"`
}

// MaxSchedules: the schedules of the admin UI
const MaxSchedules = 50

// Secret parameters are never stored in a set: the UI asks for them when it applies the set
var secretParams = []string{"password"}

// Store is the state with its file.
type Store struct {
	mu   sync.Mutex
	path string
	data Data
	Now  func() time.Time
}

// Open reads the state of dir/state.json or starts an empty one.
func Open(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "state.json"), Now: time.Now}
	raw, err := os.ReadFile(s.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &s.data); err != nil {
			return nil, err
		}
	}
	if s.data.Devices == nil {
		s.data.Devices = map[string]*Device{}
	}
	if s.data.UnlockTokens == nil {
		s.data.UnlockTokens = map[string][]byte{}
	}
	if s.data.Names == nil {
		s.data.Names = map[string]string{}
	}
	if s.data.Assigned == nil {
		s.data.Assigned = map[string]map[string]string{}
	}
	// a device of a name only (an enrollment profile request, no enrollment): its name only
	for udid, d := range s.data.Devices {
		if d.Name != "" {
			s.data.Names[udid] = d.Name
			d.Name = ""
		}
		if d.ChangedAt == "" && d.EnrolledAt == "" && d.LastSeenAt == "" {
			delete(s.data.Devices, udid)
		}
	}
	return s, nil
}

func (s *Store) now() string { return s.Now().Format(time.RFC3339) }

// save writes the file atomically; the caller holds the lock
func (s *Store) save() error {
	if len(s.data.Commands) > MaxCommands {
		s.data.Commands = s.data.Commands[len(s.data.Commands)-MaxCommands:]
	}
	if len(s.data.Events) > MaxEvents {
		s.data.Events = s.data.Events[len(s.data.Events)-MaxEvents:]
	}
	raw, err := json.MarshalIndent(&s.data, "", " ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) device(udid string) *Device {
	d, ok := s.data.Devices[udid]
	if !ok {
		d = &Device{UDID: udid}
		s.data.Devices[udid] = d
	}
	return d
}

func (s *Store) event(udid, name string, detail any) {
	s.data.Events = append(s.data.Events, &Event{At: s.now(), UDID: udid, Event: name, Detail: detail})
}

// Sent records a command sent through the UI.
func (s *Store) Sent(c *Command) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.SentAt, c.Status = s.now(), "Queued"
	s.data.Commands = append(s.data.Commands, c)
	return s.save()
}

// Answered records the report of a command; a command not sent through the UI (DDM, NanoCMD, CLI) is added with
// requestType.
func (s *Store) Answered(udid, uuid, status, requestType string, report any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.device(udid)
	d.LastSeenAt = s.now()
	if uuid == "" {
		s.event(udid, "Connect "+status, nil)
		return s.save()
	}
	var c *Command
	for i := len(s.data.Commands) - 1; i >= 0; i-- {
		if s.data.Commands[i].UUID == uuid {
			c = s.data.Commands[i]
			break
		}
	}
	if c == nil {
		c = &Command{UUID: uuid, UDID: udid, Type: requestType + " (outside the UI)"}
		s.data.Commands = append(s.data.Commands, c)
	}
	c.Status, c.AnsweredAt, c.Report = status, s.now(), report
	short := uuid
	if len(short) > 8 {
		short = short[:8]
	}
	s.event(udid, "Connect "+status+" "+short, nil)
	return s.save()
}

// Authenticate records the start of an enrollment: NanoMDM clears the queue of the device then, so its waiting
// commands are Cleared.
func (s *Store) Authenticate(udid, serial, product, osVersion string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.device(udid)
	d.Serial, d.Product, d.OSVersion = serial, product, osVersion
	d.ChangedAt, d.LastSeenAt = s.now(), s.now()
	s.clear(udid)
	s.event(udid, "Authenticate", map[string]string{"serial": serial, "product": product, "os_version": osVersion})
	return s.save()
}

// TokenUpdate records the end of an enrollment (and the token updates after it); it keeps the unlock token when the
// device sends one, and reports whether the device was not enrolled (a new enrollment).
func (s *Store) TokenUpdate(udid string, unlockToken []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.device(udid)
	enrolled := d.EnrolledAt == "" || d.CheckedOut || d.ChangedAt > d.EnrolledAt
	if enrolled {
		d.EnrolledAt = s.now()
	}
	d.CheckedOut, d.LastSeenAt = false, s.now()
	if len(unlockToken) > 0 {
		s.data.UnlockTokens[udid] = unlockToken
	}
	s.event(udid, "TokenUpdate", nil)
	return enrolled, s.save()
}

// CheckOut records the removal of the MDM profile: iOS removes every MDM profile with it.
func (s *Store) CheckOut(udid string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.device(udid)
	d.CheckedOut, d.ChangedAt, d.LastSeenAt = true, s.now(), s.now()
	s.clear(udid)
	s.event(udid, "CheckOut", nil)
	return s.save()
}

// Event records another event of a device (e.g. DeclarativeManagement).
func (s *Store) Event(udid, name string, detail any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.device(udid).LastSeenAt = s.now()
	s.event(udid, name, detail)
	return s.save()
}

func (s *Store) clear(udid string) {
	for _, c := range s.data.Commands {
		if c.UDID == udid && c.Status == "Queued" {
			c.Status, c.AnsweredAt = "Cleared", s.now()
		}
	}
}

// SetPushCert records the topic and the expiry of the uploaded push certificate.
func (s *Store) SetPushCert(topic, notAfter string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Topic, s.data.PushNotAfter = topic, notAfter
	return s.save()
}

// Topic is the push topic of the enrollment profiles, empty before the push certificate.
func (s *Store) Topic() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Topic
}

// UnlockToken of the device, nil without one.
func (s *Store) UnlockToken(udid string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.UnlockTokens[udid]
}

// Enrolled reports whether the device is enrolled now.
func (s *Store) Enrolled(udid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.data.Devices[udid]
	return ok && d.EnrolledAt != "" && !d.CheckedOut
}

// Device returns a copy of the device of the udid, false when the webhook never saw it.
func (s *Store) Device(udid string) (Device, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.data.Devices[udid]
	if !ok {
		return Device{}, false
	}
	c := *d
	c.Name = s.data.Names[udid]
	c.HasUnlock = len(s.data.UnlockTokens[udid]) > 0
	return c, true
}

// Name is the name of the device on its host, empty when it is not known.
func (s *Store) Name(udid string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.data.Names[udid]
}

// Status of a command, "" when unknown.
func (s *Store) Status(uuid string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.data.Commands) - 1; i >= 0; i-- {
		if s.data.Commands[i].UUID == uuid {
			return s.data.Commands[i].Status
		}
	}
	return ""
}

// View is the state the API shows: the newest first, no unlock token.
type View struct {
	Commands     []Command `json:"commands"`
	Events       []Event   `json:"events"`
	Devices      []Device  `json:"devices"`
	Topic        string    `json:"topic,omitempty"`
	PushNotAfter string    `json:"push_not_after,omitempty"`
}

// View returns a copy of the state.
func (s *Store) View() View {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := View{Topic: s.data.Topic, PushNotAfter: s.data.PushNotAfter}
	for i := len(s.data.Commands) - 1; i >= 0; i-- {
		v.Commands = append(v.Commands, *s.data.Commands[i])
	}
	for i := len(s.data.Events) - 1; i >= 0; i-- {
		v.Events = append(v.Events, *s.data.Events[i])
	}
	for _, d := range s.data.Devices {
		c := *d
		c.Name = s.data.Names[d.UDID]
		c.HasUnlock = len(s.data.UnlockTokens[d.UDID]) > 0
		v.Devices = append(v.Devices, c)
	}
	return v
}

// SetName records the name of the device on its host.
func (s *Store) SetName(udid, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data.Names[udid] == name {
		return nil
	}
	s.data.Names[udid] = name
	return s.save()
}

// Sets returns a copy of the saved sets, sorted by platform and name.
func (s *Store) Sets() []Set {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Set, 0, len(s.data.Sets))
	for _, set := range s.data.Sets {
		out = append(out, *set)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Platform != out[j].Platform {
			return out[i].Platform < out[j].Platform
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// SaveSet adds the set or replaces the one of the same platform and name; the secret parameters are dropped.
func (s *Store) SaveSet(set Set) error {
	set.Name = strings.TrimSpace(set.Name)
	if set.Name == "" || len(set.Name) > 80 {
		return errors.New("the name of the set is required (80 characters at most)")
	}
	if set.Platform != "ios" && set.Platform != "android" {
		return errors.New("the platform of the set: ios or android")
	}
	if len(set.Actions) == 0 {
		return errors.New("the set has no action")
	}
	set.Actions = stripSecrets(set.Actions)
	s.mu.Lock()
	defer s.mu.Unlock()
	set.UpdatedAt = s.now()
	for i, old := range s.data.Sets {
		if old.Platform == set.Platform && old.Name == set.Name {
			set.Default = old.Default
			s.data.Sets[i] = &set
			return s.save()
		}
	}
	set.Default = false
	s.data.Sets = append(s.data.Sets, &set)
	return s.save()
}

// SetDefault makes the set the default of its platform; an empty name: no default.
func (s *Store) SetDefault(platform, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := name == ""
	for _, set := range s.data.Sets {
		if set.Platform == platform {
			set.Default = set.Name == name
			found = found || set.Default
		}
	}
	if !found {
		return fmt.Errorf("no set %q of %s", name, platform)
	}
	return s.save()
}

// Assign assigns the set to the devices of the platform; an empty name removes their sets.
func (s *Store) Assign(platform, name string, devices []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name != "" && !slices.ContainsFunc(s.data.Sets, func(x *Set) bool { return x.Platform == platform && x.Name == name }) {
		return fmt.Errorf("no set %q of %s", name, platform)
	}
	m := s.data.Assigned[platform]
	if m == nil {
		m = map[string]string{}
		s.data.Assigned[platform] = m
	}
	for _, d := range devices {
		if name == "" {
			delete(m, d)
		} else {
			m[d] = name
		}
	}
	return s.save()
}

// Assigned returns a copy of the sets of the devices by platform.
func (s *Store) Assigned() map[string]map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]map[string]string{"ios": {}, "android": {}}
	for p, m := range s.data.Assigned {
		out[p] = maps.Clone(m)
	}
	return out
}

// SetOf is the set a device follows: its assigned set, else the default set of the platform (assigned reports which).
func (s *Store) SetOf(platform, device string) (set Set, assigned, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if name := s.data.Assigned[platform][device]; name != "" {
		for _, x := range s.data.Sets {
			if x.Platform == platform && x.Name == name {
				return *x, true, true
			}
		}
	}
	for _, x := range s.data.Sets {
		if x.Platform == platform && x.Default {
			return *x, false, true
		}
	}
	return Set{}, false, false
}

// DeleteSet removes the set of the platform and name.
func (s *Store) DeleteSet(platform, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, old := range s.data.Sets {
		if old.Platform == platform && old.Name == name {
			s.data.Sets = append(s.data.Sets[:i], s.data.Sets[i+1:]...)
			for d, n := range s.data.Assigned[platform] {
				if n == name {
					delete(s.data.Assigned[platform], d)
				}
			}
			return s.save()
		}
	}
	return fmt.Errorf("no set %q of %s", name, platform)
}

// stripSecrets drops the secret parameters of the actions
func stripSecrets(list []Action) []Action {
	out := make([]Action, 0, len(list))
	for _, a := range list {
		if len(a.Params) > 0 {
			params := map[string]string{}
			for k, v := range a.Params {
				if !slices.Contains(secretParams, k) {
					params[k] = v
				}
			}
			a.Params = params
		}
		out = append(out, a)
	}
	return out
}

// Schedules returns a copy of the schedules, the oldest first.
func (s *Store) Schedules() []Schedule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Schedule, 0, len(s.data.Schedules))
	for _, sc := range s.data.Schedules {
		c := *sc
		c.Devices = slices.Clone(sc.Devices)
		c.Actions = slices.Clone(sc.Actions)
		out = append(out, c)
	}
	return out
}

// AddSchedule stores a new schedule; the secret parameters are dropped (a job without them fails its step).
func (s *Store) AddSchedule(sc Schedule) error {
	if sc.ID == "" || sc.EveryHours < 1 || len(sc.Devices) == 0 || len(sc.Actions) == 0 {
		return errors.New("a schedule needs its devices, its actions and a period of 1 hour at least")
	}
	if _, err := time.Parse(time.RFC3339, sc.StartAt); err != nil {
		return errors.New("start_at: an RFC 3339 time")
	}
	sc.Actions = stripSecrets(sc.Actions)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.data.Schedules) >= MaxSchedules {
		return fmt.Errorf("%d schedules at most", MaxSchedules)
	}
	sc.CreatedAt = s.now()
	s.data.Schedules = append(s.data.Schedules, &sc)
	return s.save()
}

// DeleteSchedule removes the schedule of the ID.
func (s *Store) DeleteSchedule(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sc := range s.data.Schedules {
		if sc.ID == id {
			s.data.Schedules = append(s.data.Schedules[:i], s.data.Schedules[i+1:]...)
			return s.save()
		}
	}
	return fmt.Errorf("no schedule %q", id)
}

// ScheduleRan records the run that was due at the time: its job, or why it was skipped.
func (s *Store) ScheduleRan(id, at, job, note string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sc := range s.data.Schedules {
		if sc.ID == id {
			sc.LastRun, sc.LastJob, sc.LastNote = at, job, note
			return s.save()
		}
	}
	return fmt.Errorf("no schedule %q", id)
}
