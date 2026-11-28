package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// cryptoRoles are the roles that let a member encrypt or decrypt with a key.
// Basic roles are left out: Owner can use every key, but people don't store
// data under a key by hand.
var cryptoRoles = map[string]bool{
	"roles/cloudkms.cryptoKeyEncrypterDecrypter":              true,
	"roles/cloudkms.cryptoKeyEncrypter":                       true,
	"roles/cloudkms.cryptoKeyDecrypter":                       true,
	"roles/cloudkms.cryptoKeyEncrypterDecrypterViaDelegation": true,
	"roles/cloudkms.cryptoKeyEncrypterViaDelegation":          true,
	"roles/cloudkms.cryptoKeyDecrypterViaDelegation":          true,
	"roles/cloudkms.cryptoOperator":                           true,
}

type cleaner struct {
	http          *http.Client
	api           apis
	project       string
	projectNumber string
	keyRing       string
	minRetired    time.Duration
	dryRun        bool
	now           time.Time
	log           *slog.Logger
}

// run cleans up every symmetric key in the key ring, and reports an error if
// any key couldn't be checked.
func (c *cleaner) run(ctx context.Context) error {
	keys, err := c.keys(ctx)
	if err != nil {
		return err
	}
	projectUsers, err := c.users(ctx, http.MethodPost, c.api.crm+"/projects/"+c.project+":getIamPolicy")
	if err != nil {
		return err
	}
	ringUsers, err := c.users(ctx, http.MethodGet, c.api.kms+"/"+c.keyRing+":getIamPolicy")
	if err != nil {
		return err
	}
	failed := 0
	for _, key := range keys {
		if err := c.clean(ctx, key, slices.Concat(projectUsers, ringUsers)); err != nil {
			c.log.Error("checking key failed, keeping its versions", "key", key.Name, "error", err.Error())
			failed++
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d keys couldn't be checked", failed, len(keys))
	}
	return nil
}

// clean destroys the key's versions that nothing uses any more. Only the
// services in checkers can use a key whose versions it destroys: anyone else
// could have encrypted data this job can't see.
func (c *cleaner) clean(ctx context.Context, key Key, inherited []string) error {
	keyUsers, err := c.users(ctx, http.MethodGet, c.api.kms+"/"+key.Name+":getIamPolicy")
	if err != nil {
		return err
	}
	checkers := c.checkers()
	var checks []func(context.Context, Key, Usage) error
	var unchecked []string
	for _, member := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(inherited, keyUsers)))) {
		if check, ok := checkers[member]; ok {
			checks = append(checks, check)
		} else {
			unchecked = append(unchecked, member)
		}
	}
	if len(unchecked) > 0 {
		c.log.Info("keeping every version", "key", key.Name, "reason", "can be used by "+strings.Join(unchecked, ", ")+", whose data this job can't check")
		return nil
	}

	usage := Usage{}
	for _, check := range checks {
		if err := check(ctx, key, usage); err != nil {
			return err
		}
	}
	for _, d := range plan(key, usage, c.now, c.minRetired) {
		switch {
		case !d.Destroy:
			c.log.Info("keeping key version", "version", d.Version, "reason", d.Reason)
		case c.dryRun:
			c.log.Info("would destroy key version", "version", d.Version, "reason", d.Reason)
		default:
			var destroyed struct {
				DestroyTime time.Time `json:"destroyTime"`
			}
			if err := call(ctx, c.http, http.MethodPost, c.api.kms+"/"+d.Version+":destroy", struct{}{}, &destroyed); err != nil {
				return err
			}
			c.log.Info("scheduled key version for destruction", "version", d.Version, "reason", d.Reason, "destroy_time", destroyed.DestroyTime)
		}
	}
	return nil
}

func (c *cleaner) keys(ctx context.Context) ([]Key, error) {
	cryptoKeys, err := list[struct {
		Name    string `json:"name"`
		Purpose string `json:"purpose"`
		Primary struct {
			Name string `json:"name"`
		} `json:"primary"`
	}](ctx, c.http, c.api.kms+"/"+c.keyRing+"/cryptoKeys", nil, "cryptoKeys")
	if err != nil {
		return nil, err
	}
	var keys []Key
	for _, ck := range cryptoKeys {
		// Only symmetric keys rotate. Signing keys keep their versions.
		if ck.Purpose != "ENCRYPT_DECRYPT" {
			continue
		}
		versions, err := list[Version](ctx, c.http, c.api.kms+"/"+ck.Name+"/cryptoKeyVersions", nil, "cryptoKeyVersions")
		if err != nil {
			return nil, err
		}
		slices.SortFunc(versions, func(a, b Version) int { return a.CreateTime.Compare(b.CreateTime) })
		keys = append(keys, Key{Name: ck.Name, Primary: ck.Primary.Name, Versions: versions})
	}
	return keys, nil
}

// users returns the members that an IAM policy gives a crypto role. Policy
// version 3 keeps role names intact when bindings have conditions, and a
// conditional binding counts as a full one.
func (c *cleaner) users(ctx context.Context, method, u string) ([]string, error) {
	var body any
	if method == http.MethodPost {
		body = map[string]any{"options": map[string]int{"requestedPolicyVersion": 3}}
	} else {
		u += "?options.requestedPolicyVersion=3"
	}
	var policy struct {
		Bindings []struct {
			Role    string   `json:"role"`
			Members []string `json:"members"`
		} `json:"bindings"`
	}
	if err := call(ctx, c.http, method, u, body, &policy); err != nil {
		return nil, err
	}
	var members []string
	for _, b := range policy.Bindings {
		if cryptoRoles[b.Role] {
			members = append(members, b.Members...)
		}
	}
	return members, nil
}

// checkers maps the service agents whose data this job can list to the check
// that records which key versions that data needs.
func (c *cleaner) checkers() map[string]func(context.Context, Key, Usage) error {
	agent := func(domain string) string {
		return "serviceAccount:service-" + c.projectNumber + "@" + domain
	}
	return map[string]func(context.Context, Key, Usage) error{
		agent("gcp-sa-cloud-sql.iam.gserviceaccount.com"):     c.cloudSQLUsage,
		agent("gs-project-accounts.iam.gserviceaccount.com"):  c.storageUsage,
		agent("gcp-sa-secretmanager.iam.gserviceaccount.com"): c.secretUsage,
	}
}

// cloudSQLUsage records the versions that Cloud SQL instances, their
// point-in-time recovery logs and backups are encrypted with.
func (c *cleaner) cloudSQLUsage(ctx context.Context, key Key, usage Usage) error {
	instances, err := list[struct {
		Name                        string    `json:"name"`
		CreateTime                  time.Time `json:"createTime"`
		DiskEncryptionConfiguration struct {
			KmsKeyName string `json:"kmsKeyName"`
		} `json:"diskEncryptionConfiguration"`
		DiskEncryptionStatus struct {
			KmsKeyVersionName string `json:"kmsKeyVersionName"`
		} `json:"diskEncryptionStatus"`
		Settings struct {
			BackupConfiguration struct {
				PointInTimeRecoveryEnabled  bool `json:"pointInTimeRecoveryEnabled"`
				TransactionLogRetentionDays int  `json:"transactionLogRetentionDays"`
			} `json:"backupConfiguration"`
		} `json:"settings"`
	}](ctx, c.http, c.api.sql+"/projects/"+c.project+"/instances", nil, "items")
	if err != nil {
		return err
	}
	for _, in := range instances {
		if in.DiskEncryptionConfiguration.KmsKeyName != key.Name {
			continue
		}
		usage.add(in.DiskEncryptionStatus.KmsKeyVersionName, "the disk of Cloud SQL instance "+in.Name)
		// Cloud SQL needs the version an instance was created with for as long
		// as the instance exists. A day either side covers the delay before a
		// new primary version takes effect.
		for _, v := range key.primaryDuring(in.CreateTime.Add(-day), in.CreateTime.Add(day)) {
			usage.add(v, "Cloud SQL instance "+in.Name+", which was created with it")
		}
		if bc := in.Settings.BackupConfiguration; bc.PointInTimeRecoveryEnabled {
			days := bc.TransactionLogRetentionDays
			if days == 0 {
				days = 7
			}
			for _, v := range key.primaryDuring(c.now.Add(-time.Duration(days+1)*day), c.now) {
				usage.add(v, "the point-in-time recovery logs of Cloud SQL instance "+in.Name)
			}
		}
	}

	backups, err := list[struct {
		KmsKeyVersion string `json:"kmsKeyVersion"`
	}](ctx, c.http, c.api.sql+"/projects/"+c.project+"/backups", nil, "backups")
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, b := range backups {
		if strings.HasPrefix(b.KmsKeyVersion, key.Name+"/") {
			counts[b.KmsKeyVersion]++
		}
	}
	for v, n := range counts {
		usage.add(v, fmt.Sprintf("%d Cloud SQL backups", n))
	}
	return nil
}

// storageUsage records the versions that objects in the project's buckets are
// encrypted with, including old generations and soft-deleted objects.
func (c *cleaner) storageUsage(ctx context.Context, key Key, usage Usage) error {
	buckets, err := list[struct {
		Name string `json:"name"`
	}](ctx, c.http, c.api.storage+"/b", url.Values{"project": {c.project}, "fields": {"items(name),nextPageToken"}}, "items")
	if err != nil {
		return err
	}
	for _, b := range buckets {
		for _, pass := range []struct {
			query url.Values
			what  string
		}{
			{url.Values{"versions": {"true"}}, "objects"},
			{url.Values{"softDeleted": {"true"}}, "soft-deleted objects"},
		} {
			pass.query.Set("fields", "items(kmsKeyName),nextPageToken")
			pass.query.Set("maxResults", "1000")
			objects, err := list[struct {
				KmsKeyName string `json:"kmsKeyName"`
			}](ctx, c.http, c.api.storage+"/b/"+url.PathEscape(b.Name)+"/o", pass.query, "items")
			if err != nil {
				return err
			}
			counts := map[string]int{}
			for _, o := range objects {
				if o.KmsKeyName == key.Name || strings.HasPrefix(o.KmsKeyName, key.Name+"/") {
					counts[o.KmsKeyName]++
				}
			}
			for name, n := range counts {
				if name != key.Name {
					usage.add(name, fmt.Sprintf("%d %s in gs://%s", n, pass.what, b.Name))
					continue
				}
				for _, v := range key.Versions {
					usage.add(v.Name, fmt.Sprintf("%d %s in gs://%s that don't record their key version", n, pass.what, b.Name))
				}
			}
		}
	}
	return nil
}

// secretUsage records the versions that secret versions are encrypted with.
// Regional secrets can only use a key in their own location.
func (c *cleaner) secretUsage(ctx context.Context, key Key, usage Usage) error {
	type encryption struct {
		KmsKeyVersionName string `json:"kmsKeyVersionName"`
	}
	location := strings.Split(key.Name, "/")[3]
	for _, loc := range []string{"", location} {
		base := c.api.secrets(loc)
		parent := "projects/" + c.project
		if loc != "" {
			parent += "/locations/" + loc
		}
		secrets, err := list[struct {
			Name string `json:"name"`
		}](ctx, c.http, base+"/"+parent+"/secrets", nil, "secrets")
		if err != nil {
			return err
		}
		for _, s := range secrets {
			versions, err := list[struct {
				Name              string `json:"name"`
				State             string `json:"state"`
				ReplicationStatus struct {
					Automatic struct {
						CustomerManagedEncryption encryption `json:"customerManagedEncryption"`
					} `json:"automatic"`
					UserManaged struct {
						Replicas []struct {
							CustomerManagedEncryption encryption `json:"customerManagedEncryption"`
						} `json:"replicas"`
					} `json:"userManaged"`
				} `json:"replicationStatus"`
				CustomerManagedEncryption encryption `json:"customerManagedEncryption"`
			}](ctx, c.http, base+"/"+s.Name+"/versions", nil, "versions")
			if err != nil {
				return err
			}
			for _, v := range versions {
				if v.State == "DESTROYED" {
					continue
				}
				used := []string{v.ReplicationStatus.Automatic.CustomerManagedEncryption.KmsKeyVersionName, v.CustomerManagedEncryption.KmsKeyVersionName}
				for _, r := range v.ReplicationStatus.UserManaged.Replicas {
					used = append(used, r.CustomerManagedEncryption.KmsKeyVersionName)
				}
				parts := strings.Split(v.Name, "/")
				what := "secret " + parts[len(parts)-3] + " version " + parts[len(parts)-1]
				for _, name := range slices.Compact(slices.Sorted(slices.Values(used))) {
					if strings.HasPrefix(name, key.Name+"/") {
						usage.add(name, what)
					}
				}
			}
		}
	}
	return nil
}
