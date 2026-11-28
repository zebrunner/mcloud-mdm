package agentauth

import (
	"sync"
	"time"
)

// Known tells whether a serial is a device of the server (Headwind MDM): a device secret is accepted for the devices
// of the server only, so a device removed from it (Delete in the admin UI) gets in no more. The list is cached; a
// serial missing from it reads the list again, at most once per MinRefresh.
type Known struct {
	List       func() ([]string, error)
	TTL        time.Duration
	MinRefresh time.Duration
	Now        func() time.Time

	mu      sync.Mutex
	set     map[string]bool
	fetched time.Time
	tried   time.Time
}

func (k *Known) now() time.Time {
	if k.Now != nil {
		return k.Now()
	}
	return time.Now()
}

// Known reports the serial; an error when the list was never read (fail closed), the last list otherwise.
func (k *Known) Known(serial string) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	fresh := k.set != nil && now.Sub(k.fetched) < k.TTL
	if fresh && k.set[serial] {
		return true, nil
	}
	if k.set == nil || !fresh || now.Sub(k.tried) >= k.MinRefresh {
		k.tried = now
		list, err := k.List()
		if err != nil {
			if k.set == nil {
				return false, err
			}
			return k.set[serial], nil
		}
		k.set = make(map[string]bool, len(list))
		for _, s := range list {
			k.set[s] = true
		}
		k.fetched = now
	}
	return k.set[serial], nil
}

// Forget drops the serial from the cached list (the device was removed from the server).
func (k *Known) Forget(serial string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.set, serial)
}

// Add puts the serial into the cached list (an enrollment created the device in Headwind MDM).
func (k *Known) Add(serial string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.set != nil {
		k.set[serial] = true
	}
}
