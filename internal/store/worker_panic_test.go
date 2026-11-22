package store

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/netsurf916/RFScoutWeb/internal/analysis"
)

// A dissector panic must fail that one capture, not the server.
func TestAnalysisWorkerRecoversFromAnalyzerPanic(t *testing.T) {
	s := openTestStore(t)
	approvedDevice(t, s, "dev")
	dir := t.TempDir()
	hash := strings.Repeat("cd", 32)
	if err := os.WriteFile(filepath.Join(dir, hash+".pcapng"), []byte("capture"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePCAPImportMeta(hash, "dev", "poison.pcapng", 7); err != nil {
		t.Fatal(err)
	}

	orig := analyzeCapture
	analyzeCapture = func(io.Reader, analysis.Options) (*analysis.Result, error) { panic("index out of range") }
	t.Cleanup(func() { analyzeCapture = orig })

	n, err := NewAnalysisWorker(s, dir).RunPending()
	if err != nil || n != 1 {
		t.Fatalf("RunPending = %d, %v; want 1, nil", n, err)
	}
	var msg string
	if err := s.db.QueryRow(`SELECT COALESCE(analysis_error, '') FROM pcap_imports WHERE hash = ?`, hash).Scan(&msg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "analyzer panic") {
		t.Fatalf("analysis_error = %q; want it to record the panic", msg)
	}
	// Marked failed, so a restart does not pick it up again.
	if _, _, ok, err := s.nextStaleCapture(); err != nil || ok {
		t.Fatalf("nextStaleCapture: ok=%v err=%v; want no stale capture", ok, err)
	}
}
