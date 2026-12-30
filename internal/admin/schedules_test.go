package admin

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zebrunner/mcloud-mdm/internal/state"
)

func TestDue(t *testing.T) {
	sc := state.Schedule{StartAt: "2026-11-30T02:00:00Z", EveryHours: 24}
	at := func(s string) time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	for now, want := range map[string]string{
		"2026-11-30T01:59:00Z": "",
		"2026-11-30T02:00:00Z": "2026-11-30T02:00:00Z",
		"2026-11-30T13:00:00Z": "2026-11-30T02:00:00Z",
		"2026-12-02T02:05:00Z": "2026-12-02T02:00:00Z",
	} {
		got := due(sc, at(now))
		if (want == "" && !got.IsZero()) || (want != "" && !got.Equal(at(want))) {
			t.Errorf("%s: %v, want %s", now, got, want)
		}
	}
}

func TestSchedules(t *testing.T) {
	_, srv, st, s := setupServer(t)
	enrollDevice(t, srv, udid)
	start := time.Now().Add(-time.Minute).UTC()
	code, out := postJSON(t, srv.URL+"/api/schedules", map[string]any{
		"platform": "ios", "title": "nightly", "devices": []string{udid}, "every_hours": 24.0,
		"start_at": start.Format(time.RFC3339), "actions": []map[string]any{{"kind": "push"},
			{"kind": "preset", "name": "wifi-allowed-only", "on": true, "params": map[string]any{"ssid": "Lab", "password": "secret", "encryption": "WPA3"}}},
	})
	if code != http.StatusOK {
		t.Fatalf("add: %d %v", code, out)
	}
	list := st.Schedules()
	if len(list) != 1 || list[0].Actions[1].Params["password"] != "" || list[0].Actions[1].Params["ssid"] != "Lab" {
		t.Fatalf("the password is stored: %+v", list)
	}
	var view []map[string]any
	getJSON(t, srv.URL+"/api/schedules", &view)
	if len(view) != 1 || view[0]["next"] != start.Add(24*time.Hour).Format(time.RFC3339) {
		t.Errorf("view: %v", view)
	}
	// due: the job runs once for the time
	s.runDue(time.Now())
	s.runDue(time.Now())
	var jobs []Job
	eventually(t, "the scheduled job finished", func() bool {
		getJSON(t, srv.URL+"/api/jobs", &jobs)
		return len(jobs) == 1 && jobs[0].FinishedAt != ""
	})
	if jobs[0].Title != "nightly (scheduled)" || st.Schedules()[0].LastJob != jobs[0].ID {
		t.Errorf("job: %+v, schedule %+v", jobs[0], st.Schedules()[0])
	}
	// the password is not stored: the step fails with the reason, the push runs
	if steps := jobs[0].Targets[0].Steps; steps[0].Status != "ok" || steps[1].Status != "error" ||
		!strings.Contains(steps[1].Output, "password is not stored") {
		t.Errorf("steps: %+v %+v", steps[0], steps[1])
	}
	// a run missed while mcloud-mdm was down is skipped
	code, out = postJSON(t, srv.URL+"/api/schedules", map[string]any{
		"platform": "ios", "devices": []string{udid}, "every_hours": 24.0,
		"start_at": time.Now().Add(-3 * time.Hour).UTC().Format(time.RFC3339), "actions": []map[string]any{{"kind": "push"}},
	})
	if code != http.StatusOK {
		t.Fatalf("add: %d %v", code, out)
	}
	s.runDue(time.Now())
	if late := st.Schedules()[1]; late.LastJob != "" || !strings.Contains(late.LastNote, "skipped") || late.Title != "Push (wake up)" {
		t.Errorf("missed run: %+v", late)
	}
	for _, bad := range []map[string]any{
		{"platform": "ios", "devices": []string{udid}, "every_hours": 0.0, "start_at": start.Format(time.RFC3339), "actions": []map[string]any{{"kind": "push"}}},
		{"platform": "ios", "devices": []string{udid}, "every_hours": 24.0, "start_at": "tonight", "actions": []map[string]any{{"kind": "push"}}},
		{"platform": "ios", "devices": []string{}, "every_hours": 24.0, "start_at": start.Format(time.RFC3339), "actions": []map[string]any{{"kind": "push"}}},
		{"platform": "ios", "devices": []string{udid}, "every_hours": 24.0, "start_at": start.Format(time.RFC3339), "free_only": true, "actions": []map[string]any{{"kind": "push"}}},
	} {
		if code, out := postJSON(t, srv.URL+"/api/schedules", bad); code != http.StatusBadRequest {
			t.Errorf("%v: %d %v", bad, code, out)
		}
	}
	if code, _ := postJSON(t, srv.URL+"/api/schedules/delete", map[string]any{"id": list[0].ID}); code != http.StatusOK || len(st.Schedules()) != 1 {
		t.Errorf("delete: %d %d", code, len(st.Schedules()))
	}
}
