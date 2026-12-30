package loguard

import (
	"context"
	"encoding/json"
	"time"
)

func (m *Monitor) enqueueHTTP(event EventInput) {
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now()
	}
	m.deliveryMu.Lock()
	defer m.deliveryMu.Unlock()
	if m.deliveryClosed {
		return
	}
	if m.deliveryQueue == nil {
		m.deliveryQueue = make(chan EventInput, 2000)
		m.deliveryDone = make(chan struct{})
		go m.deliverHTTP()
	}
	select {
	case m.deliveryQueue <- event:
	default:
	}
}
func (m *Monitor) deliverHTTP() {
	defer close(m.deliveryDone)
	for head := range m.deliveryQueue {
		batch := []EventInput{head}
	drain:
		for len(batch) < 50 {
			select {
			case event, ok := <-m.deliveryQueue:
				if !ok {
					break drain
				}
				batch = append(batch, event)
			default:
				break drain
			}
		}
		for _, part := range m.splitHTTP(batch) {
			m.sendHTTP(part)
		}
	}
}

// maxHTTPBatchBytes stays well below the 1 MiB request limit of the ingest API.
const maxHTTPBatchBytes = 512 * 1024

// splitHTTP drops only the events that cannot be built or encoded and keeps every
// request below maxHTTPBatchBytes, so one event never costs its neighbours delivery.
func (m *Monitor) splitHTTP(batch []EventInput) [][]EventInput {
	var parts [][]EventInput
	var part []EventInput
	size := 0
	for _, in := range batch {
		event, err := buildEvent(in)
		if err != nil {
			continue
		}
		encoded, err := json.Marshal(event)
		if err != nil {
			continue
		}
		if len(part) > 0 && size+len(encoded) > maxHTTPBatchBytes {
			parts = append(parts, part)
			part, size = nil, 0
		}
		part = append(part, in)
		size += len(encoded)
	}
	if len(part) > 0 {
		parts = append(parts, part)
	}
	return parts
}

func (m *Monitor) sendHTTP(batch []EventInput) {
	timeout := m.timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	_, _ = m.EventBatch(ctx, batch)
}

// Close stops HTTP event admission and waits for queued delivery attempts.
// A deadline does not cancel the worker. Ingest acceptance is not guaranteed.
func (m *Monitor) Close(ctx context.Context) error {
	m.deliveryMu.Lock()
	if !m.deliveryClosed {
		m.deliveryClosed = true
		if m.deliveryQueue != nil {
			close(m.deliveryQueue)
		}
	}
	done := m.deliveryDone
	m.deliveryMu.Unlock()
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
