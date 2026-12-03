package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
)

// apis holds the Google API base URLs, so tests can point them at a fake.
type apis struct {
	kms     string
	crm     string
	sql     string
	storage string
	// secrets returns the Secret Manager base URL for a location, or the
	// global one for "".
	secrets func(location string) string
}

var googleAPIs = apis{
	kms:     "https://cloudkms.googleapis.com/v1",
	crm:     "https://cloudresourcemanager.googleapis.com/v1",
	sql:     "https://sqladmin.googleapis.com/v1",
	storage: "https://storage.googleapis.com/storage/v1",
	secrets: func(location string) string {
		if location == "" {
			return "https://secretmanager.googleapis.com/v1"
		}
		return "https://secretmanager." + location + ".rep.googleapis.com/v1"
	},
}

func call(ctx context.Context, hc *http.Client, method, u string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, r)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("%s %s: %s: %s", method, u, resp.Status, bytes.TrimSpace(msg))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// list fetches every page of a Google list API and returns the entries in
// field.
func list[T any](ctx context.Context, hc *http.Client, base string, query url.Values, field string) ([]T, error) {
	q := maps.Clone(query)
	if q == nil {
		q = url.Values{}
	}
	var all []T
	for {
		var page map[string]json.RawMessage
		if err := call(ctx, hc, http.MethodGet, base+"?"+q.Encode(), nil, &page); err != nil {
			return nil, err
		}
		if raw, ok := page[field]; ok {
			var items []T
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, fmt.Errorf("decoding %s from %s: %w", field, base, err)
			}
			all = append(all, items...)
		}
		var next string
		if raw, ok := page["nextPageToken"]; ok {
			if err := json.Unmarshal(raw, &next); err != nil {
				return nil, fmt.Errorf("decoding page token from %s: %w", base, err)
			}
		}
		if next == "" {
			return all, nil
		}
		q.Set("pageToken", next)
	}
}
