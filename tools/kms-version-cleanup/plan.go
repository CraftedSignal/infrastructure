package main

import (
	"fmt"
	"strings"
	"time"
)

const day = 24 * time.Hour

// Version is a Cloud KMS key version.
type Version struct {
	Name       string    `json:"name"`
	State      string    `json:"state"`
	CreateTime time.Time `json:"createTime"`
}

// Key is a symmetric Cloud KMS key and its versions, oldest first.
type Key struct {
	Name     string
	Primary  string
	Versions []Version
}

// primaryDuring returns the versions that were primary at some point between
// from and to. Rotation makes every new version primary, so a version is
// primary from its creation until the next version's.
func (k Key) primaryDuring(from, to time.Time) []string {
	var names []string
	for i, v := range k.Versions {
		if v.CreateTime.After(to) {
			break
		}
		if i+1 < len(k.Versions) && !k.Versions[i+1].CreateTime.After(from) {
			continue
		}
		names = append(names, v.Name)
	}
	return names
}

// Usage maps a key version name to the data that still needs it.
type Usage map[string][]string

func (u Usage) add(version, what string) {
	u[version] = append(u[version], what)
}

// Decision is what the cleanup does with one key version, and why.
type Decision struct {
	Version string
	Destroy bool
	Reason  string
}

// plan destroys the versions of key that stopped being primary at least
// minRetired ago and that nothing uses any more, and keeps the rest.
func plan(key Key, usage Usage, now time.Time, minRetired time.Duration) []Decision {
	var decisions []Decision
	for i, v := range key.Versions {
		if v.State != "ENABLED" && v.State != "DISABLED" {
			continue
		}
		d := Decision{Version: v.Name}
		switch {
		case v.Name == key.Primary:
			d.Reason = "primary version"
		case i+1 == len(key.Versions):
			d.Reason = "newest version"
		case now.Sub(key.Versions[i+1].CreateTime) < minRetired:
			d.Reason = fmt.Sprintf("replaced on %s, less than %d days ago", key.Versions[i+1].CreateTime.Format(time.DateOnly), int(minRetired/day))
		case len(usage[v.Name]) > 0:
			d.Reason = "still protects " + strings.Join(usage[v.Name], ", ")
		default:
			d.Destroy = true
			d.Reason = fmt.Sprintf("replaced on %s and nothing uses it", key.Versions[i+1].CreateTime.Format(time.DateOnly))
		}
		decisions = append(decisions, d)
	}
	return decisions
}
