package android

import (
	"encoding/json"
	"fmt"
)

// Thresholds of the health problems of a farm device
const (
	HotBattery      = 45.0
	LowStorageMB    = 1024
	LowStorageShare = 0.05
	LowBattery      = 15
)

// Health is what the agent reports of the device (custom3 of Headwind MDM, 6.40.3-mcloud+): the battery, the storage
// and the uptime.
type Health struct {
	Temp           float64 `json:"temp"`
	Battery        string  `json:"health"`
	Plugged        string  `json:"plugged"`
	Charging       bool    `json:"charging"`
	Voltage        int     `json:"voltage,omitempty"`
	StorageFreeMB  int64   `json:"storage_free_mb"`
	StorageTotalMB int64   `json:"storage_total_mb"`
	UptimeS        int64   `json:"uptime_s"`
	// Secure: the agent has WRITE_SECURE_SETTINGS (6.40.4-mcloud+, nil before)
	Secure *bool `json:"secure,omitempty"`
}

// ParseHealth reads the health of custom3, nil when the agent reports none.
func ParseHealth(custom3 string) *Health {
	var raw struct {
		MCloud int `json:"mcloud"`
		Health
	}
	if custom3 == "" || json.Unmarshal([]byte(custom3), &raw) != nil || raw.MCloud != 1 {
		return nil
	}
	return &raw.Health
}

// Problems are what is wrong with a farm device: a hot or a failed battery, no charger, a low battery that does not
// charge, a full storage.
func (h *Health) Problems(battery int) []string {
	if h == nil {
		return nil
	}
	var out []string
	if h.Temp >= HotBattery {
		out = append(out, fmt.Sprintf("battery hot: %.1f C", h.Temp))
	}
	switch {
	case h.Battery == "good" || h.Battery == "unknown" || h.Battery == "":
	// the charging pause of the battery protection of a Pixel (Battery Defender, "Charging on hold to protect
	// battery"): the health is overheat on a cool battery that is plugged in, also while it tops up a little around
	// the limit (charging for a moment)
	case h.Battery == "overheat" && h.Temp < HotBattery && h.Plugged != "":
	default:
		out = append(out, "battery "+h.Battery)
	}
	if h.Plugged == "" {
		out = append(out, "no charger")
	} else if battery > 0 && battery < LowBattery && !h.Charging {
		out = append(out, fmt.Sprintf("battery %d%%, not charging", battery))
	}
	if h.StorageTotalMB > 0 && (h.StorageFreeMB < LowStorageMB || float64(h.StorageFreeMB) < LowStorageShare*float64(h.StorageTotalMB)) {
		out = append(out, fmt.Sprintf("storage low: %d MB free", h.StorageFreeMB))
	}
	return out
}
