package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/zebrunner/mcloud-mdm/internal/nanohub"
	"github.com/zebrunner/mcloud-mdm/internal/state"
)

// scheduleGrace: a run missed by more (mcloud-mdm was down) is skipped, unless the window of the schedule is longer:
// a nightly reboot never runs in the day
const scheduleGrace = 10 * time.Minute

// due is the last time of the schedule at or before now, zero before its start
func due(sc state.Schedule, now time.Time) time.Time {
	start, err := time.Parse(time.RFC3339, sc.StartAt)
	if err != nil || now.Before(start) || sc.EveryHours < 1 {
		return time.Time{}
	}
	every := time.Duration(sc.EveryHours) * time.Hour
	return start.Add(now.Sub(start) / every * every)
}

// RunSchedules starts the jobs of the schedules when they are due, until the context ends.
func (s *Server) RunSchedules(ctx context.Context, tick time.Duration) {
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		s.runDue(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// runDue starts the job of every schedule due since its last run
func (s *Server) runDue(now time.Time) {
	for _, sc := range s.State.Schedules() {
		at := due(sc, now)
		if at.IsZero() || sc.LastRun == at.UTC().Format(time.RFC3339) {
			continue
		}
		window := time.Duration(sc.WindowMinutes) * time.Minute
		key := at.UTC().Format(time.RFC3339)
		if late := now.Sub(at); late > max(scheduleGrace, window) {
			note := fmt.Sprintf("skipped: missed by %s (mcloud-mdm was down)", late.Round(time.Minute))
			s.Log.Warn("schedule skipped", "schedule", sc.ID, "title", sc.Title, "due", key, "late", late.Round(time.Second))
			_ = s.State.ScheduleRan(sc.ID, key, "", note)
			continue
		}
		opts := JobOptions{FreeOnly: sc.FreeOnly}
		if window > 0 {
			opts.Until = at.Add(window)
		}
		job, err := s.startJob(sc.Platform, sc.Title+" (scheduled)", sc.Devices, sc.Actions, opts)
		note, id := "", ""
		if err != nil {
			note = "not started: " + err.Error()
			s.Log.Error("schedule not started", "schedule", sc.ID, "err", err)
		} else {
			id = job.ID
		}
		_ = s.State.ScheduleRan(sc.ID, key, id, note)
	}
}

// schedulesView: the schedules with their next run
func (s *Server) schedulesView(w http.ResponseWriter, _ *http.Request) {
	type view struct {
		state.Schedule
		Next string `json:"next,omitempty"`
	}
	now := time.Now()
	out := []view{}
	for _, sc := range s.State.Schedules() {
		v := view{Schedule: sc}
		if start, err := time.Parse(time.RFC3339, sc.StartAt); err == nil {
			next := start
			if !now.Before(start) {
				next = due(sc, now).Add(time.Duration(sc.EveryHours) * time.Hour)
			}
			v.Next = next.UTC().Format(time.RFC3339)
		}
		out = append(out, v)
	}
	reply(w, http.StatusOK, out)
}

// scheduleAdd: {platform, title, devices, actions, start_at, every_hours, free_only, window_minutes}
func (s *Server) scheduleAdd(w http.ResponseWriter, _ *http.Request, body map[string]any) {
	list, err := actions(body)
	if err == nil {
		err = checkStored(str(body, "platform"), list)
	}
	if err == nil {
		err = s.checkActions(str(body, "platform"), list)
	}
	devices := stringList(body["devices"])
	if err == nil && (len(devices) == 0 || len(devices) > MaxJobDevices) {
		err = fmt.Errorf("1 to %d devices", MaxJobDevices)
	}
	every, _ := body["every_hours"].(float64)
	window, _ := body["window_minutes"].(float64)
	if err == nil && (every < 1 || every > 24*31 || window < 0 || window > every*60) {
		err = errors.New("every_hours: 1 to 744, window_minutes: 0 to the period")
	}
	free, _ := body["free_only"].(bool)
	if err == nil && free && s.STF == nil {
		err = errors.New("free devices only: no STF (MDM_STF_URL)")
	}
	sc := state.Schedule{ID: nanohub.NewUUID()[:8], Platform: str(body, "platform"), Title: str(body, "title"),
		Devices: devices, Actions: list, StartAt: str(body, "start_at"), EveryHours: int(every), FreeOnly: free,
		WindowMinutes: int(window)}
	if sc.Title == "" {
		sc.Title = fmt.Sprintf("%d actions", len(list))
		if len(list) == 1 {
			sc.Title = actionTitle(sc.Platform, list[0])
		}
	}
	if err == nil {
		err = s.State.AddSchedule(sc)
	}
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	s.Log.Info("schedule added", "schedule", sc.ID, "platform", sc.Platform, "title", sc.Title, "devices", len(devices),
		"start_at", sc.StartAt, "every_hours", sc.EveryHours)
	reply(w, http.StatusOK, map[string]string{"id": sc.ID})
}

func (s *Server) scheduleDelete(w http.ResponseWriter, _ *http.Request, body map[string]any) {
	if err := s.State.DeleteSchedule(str(body, "id")); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	s.Log.Info("schedule deleted", "schedule", str(body, "id"))
	reply(w, http.StatusOK, map[string]bool{"ok": true})
}
