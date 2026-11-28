package agent

// Intelligence snapshot pull.
//
// An enrolled agent can replace its whole intelligence cache with the
// server's verified snapshot instead of synchronizing NVD itself. The flow
// is the same discipline as self-update: download to a temp file, verify the
// SHA-256 the server committed to, validate the SQLite file opens cleanly,
// and only then atomically swap it in — a failed or interrupted download
// leaves the previous dataset untouched.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

// PullIntelResult reports one snapshot pull.
type PullIntelResult struct {
	Pulled  bool
	Bytes   int64
	SHA256  string
	BuiltAt string
	Reason  string
}

// PullIntel downloads the server's intelligence snapshot and swaps it in.
func PullIntel(ctx context.Context, cfg Config, cachePath string, logf func(format string, args ...any)) (PullIntelResult, error) {
	res := PullIntelResult{}
	if strings.TrimSpace(cfg.Server) == "" {
		res.Reason = "this agent is not enrolled; enroll first (clanker-guard-agent enroll ...)"
		return res, nil
	}
	if strings.TrimSpace(cfg.Token) == "" {
		res.Reason = "this agent has no credential; enroll first"
		return res, nil
	}
	if err := ValidateTransport(cfg.Server, cfg.AllowInsecureHTTP); err != nil {
		return res, err
	}

	url := strings.TrimRight(cfg.Server, "/") + "/api/intel/snapshot"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return res, err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	// Do NOT set Accept-Encoding manually: Go's transport adds gzip and
	// decompresses transparently only when it set the header itself, and
	// the committed checksum covers the uncompressed bytes.
	client := &http.Client{Timeout: 0} // large transfer; context governs
	resp, err := client.Do(req)
	if err != nil {
		return res, fmt.Errorf("could not reach the server: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return res, fmt.Errorf("the server refused this agent's credential (HTTP %d)", resp.StatusCode)
	default:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return res, fmt.Errorf("the server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	expect := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-Intel-SHA256")))
	res.BuiltAt = resp.Header.Get("X-Intel-Built-At")
	if len(expect) != 64 {
		return res, fmt.Errorf("the server did not commit to a snapshot checksum")
	}

	dir := filepath.Dir(cachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return res, err
	}
	tmp, err := os.CreateTemp(dir, ".intel-pull-*")
	if err != nil {
		return res, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), resp.Body)
	if err != nil {
		tmp.Close()
		return res, fmt.Errorf("download interrupted after %d bytes: %w", n, err)
	}
	if err := tmp.Close(); err != nil {
		return res, err
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != expect {
		return res, fmt.Errorf("checksum mismatch: downloaded %s, server committed to %s; refusing the snapshot", got, expect)
	}
	if err := verifySQLite(tmpName); err != nil {
		return res, fmt.Errorf("the downloaded snapshot is not a valid database: %w", err)
	}

	// Swap: keep the previous dataset as a backup, then atomically rename.
	if _, err := os.Stat(cachePath); err == nil {
		_ = os.Rename(cachePath, cachePath+".previous")
	}
	if err := os.Rename(tmpName, cachePath); err != nil {
		return res, fmt.Errorf("install snapshot: %w", err)
	}
	res.Pulled = true
	res.Bytes = n
	res.SHA256 = expect
	return res, nil
}

// verifySQLite checks the downloaded file opens and passes a quick integrity
// check, so a truncated-but-matching-hash corruption (compromised server)
// still cannot install a broken dataset.
func verifySQLite(path string) error {
	db, err := openSQLite(path)
	if err != nil {
		return err
	}
	defer db.Close()
	var ok string
	if err := db.QueryRow(`PRAGMA quick_check`).Scan(&ok); err != nil {
		return err
	}
	if ok != "ok" {
		return fmt.Errorf("quick_check reported %q", ok)
	}
	return nil
}
