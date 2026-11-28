package main

import (
	"maps"
	"slices"
	"testing"
	"time"
)

func date(s string) time.Time {
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		panic(err)
	}
	return t
}

const testKey = "projects/p/locations/europe-west1/keyRings/r/cryptoKeys/k"

func testVersions(created ...string) Key {
	key := Key{Name: testKey}
	for i, c := range created {
		key.Versions = append(key.Versions, Version{Name: testKey + "/cryptoKeyVersions/" + string(rune('1'+i)), State: "ENABLED", CreateTime: date(c)})
	}
	key.Primary = key.Versions[len(key.Versions)-1].Name
	return key
}

func TestPrimaryDuring(t *testing.T) {
	key := testVersions("2026-02-19", "2026-05-20", "2026-08-18")
	for _, tc := range []struct {
		from, to string
		want     []string
	}{
		{"2026-02-18", "2026-02-20", []string{"1"}},
		{"2026-05-19", "2026-05-21", []string{"1", "2"}},
		{"2026-05-20", "2026-05-20", []string{"2"}},
		{"2026-10-10", "2026-10-18", []string{"3"}},
		{"2026-01-01", "2026-02-01", nil},
	} {
		var want []string
		for _, n := range tc.want {
			want = append(want, testKey+"/cryptoKeyVersions/"+n)
		}
		if got := key.primaryDuring(date(tc.from), date(tc.to)); !slices.Equal(got, want) {
			t.Errorf("primaryDuring(%s, %s) = %v, want %v", tc.from, tc.to, got, want)
		}
	}
}

func TestPlan(t *testing.T) {
	key := testVersions("2026-02-19", "2026-05-20", "2026-08-18", "2026-10-01")
	key.Versions[2].State = "DISABLED"
	usage := Usage{}
	usage.add(key.Versions[0].Name, "the disk of Cloud SQL instance db")

	got := map[string]bool{}
	for _, d := range plan(key, usage, date("2026-10-18"), 30*day) {
		got[d.Version[len(d.Version)-1:]] = d.Destroy
	}
	want := map[string]bool{
		"1": false, // in use
		"2": true,  // replaced on 2026-08-18, unused
		"3": false, // replaced 17 days ago
		"4": false, // primary
	}
	if !maps.Equal(got, want) {
		t.Errorf("plan = %v, want %v", got, want)
	}
}

func TestPlanSkipsDestroyedAndNewestVersions(t *testing.T) {
	key := testVersions("2026-02-19", "2026-05-20", "2026-08-18")
	key.Versions[0].State = "DESTROYED"
	// A version created without being made primary is still the newest.
	key.Primary = key.Versions[1].Name

	for _, d := range plan(key, Usage{}, date("2027-10-18"), 30*day) {
		if d.Destroy {
			t.Errorf("plan destroys %s (%s)", d.Version, d.Reason)
		}
		if d.Version == key.Versions[0].Name {
			t.Errorf("plan includes destroyed version %s", d.Version)
		}
	}
}
