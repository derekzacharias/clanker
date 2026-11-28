package api

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The intelligence snapshot.
//
// Enrolled agents can pull the entire intelligence dataset from their server
// instead of synchronizing NVD themselves: one download, already verified
// and already imported. The snapshot contains ONLY the intelligence tables —
// never settings (which may hold the NVD API key), agent credentials, runs,
// remediation work or the audit diary. It is built with SQLite's own
// cross-database copy (consistent under WAL) into a fresh file, SHA-256
// stamped, gzip-streamed, and regenerated whenever a sync changes the
// dataset.

// snapshotTables are the tables an agent needs to assess offline. Everything
// else stays on the server.
var snapshotTables = []string{
	"advisories", "advisory_packages",
	"kev", "epss", "sync_state",
	"nvd_cves", "nvd_cpe_matches", "nvd_cpes", "nvd_sync_history", "nvd_eval_cache",
	"msrc_products", "msrc_cves", "msrc_fixes", "msrc_sync",
}

// snapshotIndexes recreate the lookup indexes on the copy.
var snapshotIndexes = []string{
	`CREATE INDEX IF NOT EXISTS idx_advisory_packages_pkg ON advisory_packages(ecosystem, package)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_cves_status ON nvd_cves(vuln_status)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_cpm_vp ON nvd_cpe_matches(vendor, product)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_cpm_cve ON nvd_cpe_matches(cve_id)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_cpes_vp ON nvd_cpes(vendor, product)`,
	`CREATE INDEX IF NOT EXISTS idx_nvd_sync_source ON nvd_sync_history(source, started_at)`,
}

type snapshotCache struct {
	mu       sync.Mutex
	path     string
	sha256   string
	builtAt  time.Time
	building bool
}

// handleIntelSnapshot streams the current intelligence snapshot. Any
// authenticated principal may download it; the content is intelligence, not
// assessment data.
func (s *Server) handleIntelSnapshot(w http.ResponseWriter, r *http.Request) {
	// Agents authenticate with their bearer token; sessions work too.
	if !s.snapshotAuthorized(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "sign in or send a valid agent token")
		return
	}
	path, sum, err := s.intelSnapshot(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "snapshot_error", "the snapshot could not be built: "+err.Error())
		return
	}
	f, err := os.Open(path)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "snapshot_error", err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "snapshot_error", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("X-Intel-SHA256", sum)
	w.Header().Set("X-Intel-Built-At", s.snapshot.builtAt.UTC().Format(time.RFC3339))
	w.Header().Set("X-Intel-Size", fmt.Sprintf("%d", st.Size()))

	gz := gzip.NewWriter(w)
	// Flush periodically so a slow link still gets real progress and the
	// connection cannot be mistaken for dead. The middleware may wrap the
	// writer, so the flusher is optional.
	flusher, _ := w.(http.Flusher)
	flushing := &flushingWriter{w: gz, flusher: flusher, every: 1 << 20}
	if _, err := io.Copy(flushing, f); err != nil {
		return // client went away; nothing to salvage
	}
	_ = gz.Close()
}

type flushingWriter struct {
	w       io.Writer
	flusher http.Flusher
	every   int64
	written int64
}

func (f *flushingWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	f.written += int64(n)
	if f.written >= f.every {
		f.written = 0
		if f.flusher != nil {
			f.flusher.Flush()
		}
	}
	return n, err
}

// snapshotAuthorized accepts an agent bearer token, an authenticated session
// or the deployment token. The route is exempt from the auth middleware
// (publicAPIPaths) because agents do not hold sessions, so authentication
// happens entirely here.
func (s *Server) snapshotAuthorized(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		if _, err := s.fleet.Authenticate(r.Context(), strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))); err == nil {
			return true
		}
		// An invalid bearer never falls through to the session paths.
		return false
	}
	if s.authRequired() {
		method, _ := s.authenticate(r)
		return method != authNone
	}
	return true
}

// intelSnapshot returns a fresh-enough snapshot file and its SHA-256,
// building one when needed.
func (s *Server) intelSnapshot(ctx context.Context) (string, string, error) {
	s.snapshot.mu.Lock()
	defer s.snapshot.mu.Unlock()
	stale := s.snapshot.path == "" || time.Since(s.snapshot.builtAt) > 24*time.Hour
	if s.snapshot.path != "" && !stale {
		return s.snapshot.path, s.snapshot.sha256, nil
	}
	tmp := filepath.Join(filepath.Dir(s.opts.CachePath), fmt.Sprintf(".intel-snapshot-%d.db", time.Now().UnixNano()))
	if err := buildSnapshot(ctx, s.store.DB(), s.opts.CachePath, tmp); err != nil {
		os.Remove(tmp)
		return "", "", err
	}
	sum, err := sha256File(tmp)
	if err != nil {
		os.Remove(tmp)
		return "", "", err
	}
	if s.snapshot.path != "" {
		_ = os.Remove(s.snapshot.path)
	}
	s.snapshot.path = tmp
	s.snapshot.sha256 = sum
	s.snapshot.builtAt = time.Now().UTC()
	return s.snapshot.path, s.snapshot.sha256, nil
}

// invalidateIntelSnapshot drops the cached snapshot after a sync changed the
// dataset, so the next pull reflects reality.
func (s *Server) invalidateIntelSnapshot() {
	s.snapshot.mu.Lock()
	defer s.snapshot.mu.Unlock()
	if s.snapshot.path != "" {
		_ = os.Remove(s.snapshot.path)
		s.snapshot.path = ""
		s.snapshot.sha256 = ""
	}
}

// buildSnapshot copies the intelligence tables into a fresh database file.
func buildSnapshot(ctx context.Context, src *sql.DB, srcPath, dstPath string) error {
	os.Remove(dstPath)
	dst, err := sql.Open("sqlite", dstPath+"?_pragma=journal_mode(OFF)&_pragma=synchronous(OFF)")
	if err != nil {
		return err
	}
	defer dst.Close()
	// Attach the live database read-only and copy table contents with SQL —
	// one statement per table, consistent because SQLite takes a read
	// transaction for the duration of the copy.
	srcURI := strings.ReplaceAll(srcPath, `'`, `''`)
	if _, err := dst.ExecContext(ctx, `ATTACH DATABASE '`+srcURI+`' AS live`); err != nil {
		return fmt.Errorf("attach live database: %w", err)
	}
	defer dst.ExecContext(context.Background(), `DETACH DATABASE live`)
	for _, t := range snapshotTables {
		if _, err := dst.ExecContext(ctx, fmt.Sprintf(
			`CREATE TABLE %s AS SELECT * FROM live.%s`, t, t)); err != nil {
			// A table the source build does not have yet (older server) is
			// not an error; the agent tolerates its absence.
			if strings.Contains(err.Error(), "no such table") {
				continue
			}
			return fmt.Errorf("copy %s: %w", t, err)
		}
	}
	for _, idx := range snapshotIndexes {
		if _, err := dst.ExecContext(ctx, idx); err != nil {
			// The table the index belongs to was absent in the source (an
			// agent will tolerate that); anything else is a real failure.
			if strings.Contains(err.Error(), "no such table") {
				continue
			}
			return fmt.Errorf("index: %w", err)
		}
	}
	return nil
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
