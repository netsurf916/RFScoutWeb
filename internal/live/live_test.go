package live

import (
	"bufio"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func readEvents(t *testing.T, srv *httptest.Server, lastID string, want int) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL, nil)
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" || resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("headers %v", resp.Header)
	}
	var got []string
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() && len(got) < want {
		if line := sc.Text(); strings.HasPrefix(line, "event: ") {
			got = append(got, strings.TrimPrefix(line, "event: "))
		}
	}
	return got
}

func TestReplayAfterReconnect(t *testing.T) {
	b := NewBroker()
	srv := httptest.NewServer(b)
	defer srv.Close()
	b.Publish("upload", map[string]int{"n": 1})
	b.Publish("analysis_done", map[string]int{"n": 2})
	b.Publish("data_changed", nil)
	got := readEvents(t, srv, "1", 2)
	if strings.Join(got, ",") != "analysis_done,data_changed" {
		t.Fatalf("replay %v", got)
	}
}

func TestLiveDelivery(t *testing.T) {
	b := NewBroker()
	srv := httptest.NewServer(b)
	defer srv.Close()
	go func() {
		for b.Viewers() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		b.Publish("alert", map[string]string{"mac": "aa:bb:cc:dd:ee:ff"})
	}()
	if got := readEvents(t, srv, "", 1); len(got) != 1 || got[0] != "alert" {
		t.Fatalf("got %v", got)
	}
}

func TestNilBrokerPublishIsSafe(t *testing.T) {
	var b *Broker
	b.Publish("x", nil)
}
