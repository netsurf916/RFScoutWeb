// Package live fans server activity out to connected map viewers as
// Server-Sent Events: uploads arriving, capture analysis progress, new
// alerts, and "data changed" notices that tell the viewer to refresh.
package live

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Event is one message to viewers.
type Event struct {
	ID   uint64
	Type string
	Data json.RawMessage
}

// Broker keeps a short replay buffer so a viewer that reconnects (the
// browser's EventSource does so on its own) misses nothing in between.
type Broker struct {
	mu     sync.Mutex
	nextID uint64
	recent []Event
	subs   map[chan Event]struct{}
}

const replay = 256

// NewBroker returns an empty broker.
func NewBroker() *Broker {
	return &Broker{nextID: 1, subs: map[chan Event]struct{}{}}
}

// Publish sends an event to every viewer. It never blocks: a viewer too
// slow to keep up loses events and is told to resynchronize.
func (b *Broker) Publish(typ string, data any) {
	if b == nil {
		return
	}
	raw, err := json.Marshal(data)
	if err != nil {
		log.Printf("live: encode %s: %v", typ, err)
		return
	}
	b.mu.Lock()
	ev := Event{ID: b.nextID, Type: typ, Data: raw}
	b.nextID++
	b.recent = append(b.recent, ev)
	if len(b.recent) > replay {
		b.recent = b.recent[len(b.recent)-replay:]
	}
	for ch := range b.subs {
		select {
		case ch <- ev:
		default:
			// Dropped: the viewer resynchronizes from the gap in IDs.
		}
	}
	b.mu.Unlock()
}

func (b *Broker) subscribe(lastID uint64) (chan Event, []Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	ch := make(chan Event, 64)
	b.subs[ch] = struct{}{}
	var missed []Event
	if lastID > 0 {
		for _, ev := range b.recent {
			if ev.ID > lastID {
				missed = append(missed, ev)
			}
		}
	}
	return ch, missed
}

func (b *Broker) unsubscribe(ch chan Event) {
	b.mu.Lock()
	delete(b.subs, ch)
	b.mu.Unlock()
}

// Viewers reports how many viewers are connected.
func (b *Broker) Viewers() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}

const heartbeat = 15 * time.Second

// ServeHTTP streams events. It disables proxy buffering per response
// (X-Accel-Buffering) and sends a comment every 15 s, which keeps the
// connection inside nginx's default 60 s read timeout, so no proxy
// configuration change is needed.
func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Connection", "keep-alive")

	var lastID uint64
	if v := r.Header.Get("Last-Event-ID"); v != "" {
		lastID, _ = strconv.ParseUint(v, 10, 64)
	}
	ch, missed := b.subscribe(lastID)
	defer b.unsubscribe(ch)

	write := func(format string, args ...any) bool {
		// The server-wide WriteTimeout would otherwise end the stream.
		_ = rc.SetWriteDeadline(time.Now().Add(heartbeat * 2))
		if _, err := fmt.Fprintf(w, format, args...); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !write("retry: 3000\n: connected\n\n") {
		return
	}
	send := func(ev Event) bool {
		return write("id: %d\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, ev.Data)
	}
	for _, ev := range missed {
		if !send(ev) {
			return
		}
	}
	t := time.NewTicker(heartbeat)
	defer t.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev := <-ch:
			if !send(ev) {
				return
			}
		case <-t.C:
			if !write(": ping\n\n") {
				return
			}
		}
	}
}
