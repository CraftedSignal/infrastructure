// Command kms-version-cleanup destroys the Cloud KMS key versions in a key
// ring that nothing uses any more. See README.md for how it decides.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"time"

	"golang.org/x/oauth2/google"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{ReplaceAttr: cloudLogging}))
	if err := run(log); err != nil {
		log.Error("kms version cleanup failed", "error", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	c := &cleaner{
		api:           googleAPIs,
		project:       os.Getenv("PROJECT_ID"),
		projectNumber: os.Getenv("PROJECT_NUMBER"),
		keyRing:       os.Getenv("KEY_RING"),
		now:           time.Now().UTC(),
		log:           log,
	}
	if c.project == "" || c.projectNumber == "" || c.keyRing == "" {
		return fmt.Errorf("PROJECT_ID, PROJECT_NUMBER and KEY_RING are required")
	}
	minRetiredDays, err := strconv.Atoi(env("MIN_RETIRED_DAYS", "30"))
	if err != nil {
		return fmt.Errorf("MIN_RETIRED_DAYS: %w", err)
	}
	c.minRetired = time.Duration(minRetiredDays) * day
	if c.dryRun, err = strconv.ParseBool(env("DRY_RUN", "false")); err != nil {
		return fmt.Errorf("DRY_RUN: %w", err)
	}

	ctx := context.Background()
	if c.http, err = google.DefaultClient(ctx, "https://www.googleapis.com/auth/cloud-platform"); err != nil {
		return err
	}
	return c.run(ctx)
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// cloudLogging renames slog's level and message keys to the ones Cloud
// Logging reads.
func cloudLogging(_ []string, a slog.Attr) slog.Attr {
	switch a.Key {
	case slog.LevelKey:
		a.Key = "severity"
	case slog.MessageKey:
		a.Key = "message"
	}
	return a
}
