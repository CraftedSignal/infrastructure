package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const (
	ring       = "projects/p/locations/europe-west1/keyRings/r"
	sqlKey     = ring + "/cryptoKeys/sql"
	storageKey = ring + "/cryptoKeys/storage"
	gkeKey     = ring + "/cryptoKeys/gke"
	signingKey = ring + "/cryptoKeys/attestor"
)

func agent(domain string) string {
	return `"serviceAccount:service-123@` + domain + `"`
}

func policy(role string, members ...string) string {
	return `{"bindings": [{"role": "` + role + `", "members": [` + strings.Join(members, ",") + `]}]}`
}

func versions(key string, created ...string) string {
	var vs []string
	for i, c := range created {
		vs = append(vs, `{"name": "`+key+`/cryptoKeyVersions/`+string(rune('1'+i))+`", "state": "ENABLED", "createTime": "`+c+`T12:00:00Z"}`)
	}
	return `{"cryptoKeyVersions": [` + strings.Join(vs, ",") + `]}`
}

// fixture is a project modelled on prod on 2026-10-18: Cloud SQL still runs
// on the version it was created with, its backups are on the primary, the
// audit bucket holds objects from every version, and the database password
// secrets are on the storage key's first version.
func fixture() map[string]string {
	return map[string]string{
		"GET /kms/" + ring + "/cryptoKeys": `{"cryptoKeys": [
			{"name": "` + sqlKey + `", "purpose": "ENCRYPT_DECRYPT", "primary": {"name": "` + sqlKey + `/cryptoKeyVersions/3"}},
			{"name": "` + storageKey + `", "purpose": "ENCRYPT_DECRYPT", "primary": {"name": "` + storageKey + `/cryptoKeyVersions/3"}},
			{"name": "` + gkeKey + `", "purpose": "ENCRYPT_DECRYPT", "primary": {"name": "` + gkeKey + `/cryptoKeyVersions/3"}},
			{"name": "` + signingKey + `", "purpose": "ASYMMETRIC_SIGN"}]}`,
		"GET /kms/" + sqlKey + "/cryptoKeyVersions":     versions(sqlKey, "2026-02-19", "2026-05-20", "2026-08-18"),
		"GET /kms/" + storageKey + "/cryptoKeyVersions": versions(storageKey, "2026-02-19", "2026-05-20", "2026-08-18"),
		"GET /kms/" + gkeKey + "/cryptoKeyVersions":     versions(gkeKey, "2026-02-19", "2026-05-20", "2026-08-18"),

		"POST /crm/projects/p:getIamPolicy":  policy("roles/owner", `"user:owner@example.com"`),
		"GET /kms/" + ring + ":getIamPolicy": `{}`,
		"GET /kms/" + sqlKey + ":getIamPolicy": policy("roles/cloudkms.cryptoKeyEncrypterDecrypter",
			agent("gcp-sa-cloud-sql.iam.gserviceaccount.com")),
		"GET /kms/" + storageKey + ":getIamPolicy": policy("roles/cloudkms.cryptoKeyEncrypterDecrypter",
			agent("gs-project-accounts.iam.gserviceaccount.com"), agent("gcp-sa-secretmanager.iam.gserviceaccount.com")),
		"GET /kms/" + gkeKey + ":getIamPolicy": policy("roles/cloudkms.cryptoKeyEncrypterDecrypter",
			agent("container-engine-robot.iam.gserviceaccount.com")),

		"GET /sql/projects/p/instances": `{"items": [{"name": "db", "createTime": "2026-02-19T12:18:28Z",
			"diskEncryptionConfiguration": {"kmsKeyName": "` + sqlKey + `"},
			"diskEncryptionStatus": {"kmsKeyVersionName": "` + sqlKey + `/cryptoKeyVersions/1"},
			"settings": {"backupConfiguration": {"pointInTimeRecoveryEnabled": true, "transactionLogRetentionDays": 7}}}]}`,
		"GET /sql/projects/p/backups":         `{"backups": [{"kmsKeyVersion": "` + sqlKey + `/cryptoKeyVersions/3"}], "nextPageToken": "b2"}`,
		"GET /sql/projects/p/backups page=b2": `{"backups": [{"kmsKeyVersion": "` + sqlKey + `/cryptoKeyVersions/3"}]}`,

		"GET /storage/b":                 `{"items": [{"name": "audit"}, {"name": "batch"}]}`,
		"GET /storage/b/audit/o":         `{"items": [{"kmsKeyName": "` + storageKey + `/cryptoKeyVersions/1"}], "nextPageToken": "o2"}`,
		"GET /storage/b/audit/o page=o2": `{"items": [{"kmsKeyName": "` + storageKey + `/cryptoKeyVersions/3"}]}`,
		"GET /storage/b/audit/o soft":    `{"items": [{"kmsKeyName": "` + storageKey + `/cryptoKeyVersions/2"}]}`,
		"GET /storage/b/batch/o":         `{}`,
		"GET /storage/b/batch/o soft":    `{}`,

		"GET /sm/projects/p/secrets": `{"secrets": [{"name": "projects/123/secrets/db-password"}]}`,
		"GET /sm/projects/123/secrets/db-password/versions": `{"versions": [
			{"name": "projects/123/secrets/db-password/versions/2", "state": "DESTROYED"},
			{"name": "projects/123/secrets/db-password/versions/1", "state": "ENABLED",
			 "replicationStatus": {"userManaged": {"replicas": [{"customerManagedEncryption": {"kmsKeyVersionName": "` + storageKey + `/cryptoKeyVersions/1"}}]}}}]}`,
		"GET /sm-europe-west1/projects/p/locations/europe-west1/secrets": `{}`,
	}
}

type fakeGoogle struct {
	responses map[string]string
	destroyed []string
}

func (f *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route := r.Method + " " + r.URL.Path
	if p := r.URL.Query().Get("pageToken"); p != "" {
		route += " page=" + p
	}
	if r.URL.Query().Get("softDeleted") == "true" {
		route += " soft"
	}
	if version, ok := strings.CutSuffix(r.URL.Path, ":destroy"); ok && r.Method == http.MethodPost {
		f.destroyed = append(f.destroyed, strings.TrimPrefix(version, "/kms/"))
		_, _ = w.Write([]byte(`{"destroyTime": "2026-11-17T08:00:00Z"}`))
		return
	}
	body, ok := f.responses[route]
	if !ok {
		http.Error(w, "unexpected request "+route, http.StatusNotFound)
		return
	}
	_, _ = w.Write([]byte(body))
}

type logLine struct {
	Message string `json:"message"`
	Key     string `json:"key"`
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

func runCleanup(t *testing.T, responses map[string]string, dryRun bool) (*fakeGoogle, []logLine, error) {
	t.Helper()
	fake := &fakeGoogle{responses: responses}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	var out bytes.Buffer
	c := &cleaner{
		http: srv.Client(),
		api: apis{
			kms:     srv.URL + "/kms",
			crm:     srv.URL + "/crm",
			sql:     srv.URL + "/sql",
			storage: srv.URL + "/storage",
			secrets: func(location string) string {
				if location == "" {
					return srv.URL + "/sm"
				}
				return srv.URL + "/sm-" + location
			},
		},
		project:       "p",
		projectNumber: "123",
		keyRing:       ring,
		minRetired:    30 * day,
		dryRun:        dryRun,
		now:           date("2026-10-18"),
		log:           slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{ReplaceAttr: cloudLogging})),
	}
	err := c.run(context.Background())

	var lines []logLine
	for _, raw := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n")) {
		var l logLine
		if err := json.Unmarshal(raw, &l); err != nil {
			t.Fatalf("log line %q: %v", raw, err)
		}
		lines = append(lines, l)
	}
	return fake, lines, err
}

func reason(lines []logLine, version string) string {
	for _, l := range lines {
		if l.Version == version {
			return l.Message + ": " + l.Reason
		}
	}
	return ""
}

func TestRunDestroysOnlyVersionsNothingUses(t *testing.T) {
	fake, lines, err := runCleanup(t, fixture(), false)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{sqlKey + "/cryptoKeyVersions/2"}; !slices.Equal(fake.destroyed, want) {
		t.Errorf("destroyed %v, want %v", fake.destroyed, want)
	}
	for version, want := range map[string]string{
		sqlKey + "/cryptoKeyVersions/1":     "the disk of Cloud SQL instance db, Cloud SQL instance db, which was created with it",
		sqlKey + "/cryptoKeyVersions/3":     "primary version",
		storageKey + "/cryptoKeyVersions/1": "secret db-password version 1",
		storageKey + "/cryptoKeyVersions/2": "1 soft-deleted objects in gs://audit",
		storageKey + "/cryptoKeyVersions/3": "primary version",
	} {
		if got := reason(lines, version); !strings.Contains(got, want) {
			t.Errorf("%s: got %q, want it to mention %q", version, got, want)
		}
	}
	if !slices.ContainsFunc(lines, func(l logLine) bool {
		return l.Key == gkeKey && strings.Contains(l.Reason, "container-engine-robot")
	}) {
		t.Error("expected the GKE key to be kept because GKE can use it")
	}
}

func TestRunDryRunDestroysNothing(t *testing.T) {
	fake, lines, err := runCleanup(t, fixture(), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.destroyed) > 0 {
		t.Errorf("dry run destroyed %v", fake.destroyed)
	}
	if got := reason(lines, sqlKey+"/cryptoKeyVersions/2"); !strings.HasPrefix(got, "would destroy key version") {
		t.Errorf("got %q, want a would-destroy line", got)
	}
}

func TestRunKeepsVersionsWhenUsageCantBeChecked(t *testing.T) {
	responses := fixture()
	delete(responses, "GET /sql/projects/p/backups page=b2")

	fake, _, err := runCleanup(t, responses, false)
	if err == nil {
		t.Fatal("expected an error when backups can't be listed")
	}
	if len(fake.destroyed) > 0 {
		t.Errorf("destroyed %v after a failed check", fake.destroyed)
	}
}

func TestRunKeepsVersionsWhenAnotherIdentityCanUseTheKey(t *testing.T) {
	responses := fixture()
	responses["POST /crm/projects/p:getIamPolicy"] = policy("roles/cloudkms.cryptoKeyDecrypter", `"serviceAccount:reader@p.iam.gserviceaccount.com"`)

	fake, _, err := runCleanup(t, responses, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.destroyed) > 0 {
		t.Errorf("destroyed %v although another identity can decrypt", fake.destroyed)
	}
}
