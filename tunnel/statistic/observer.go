package statistic

import (
	"net/netip"
	"time"
)

// FlowSnapshot contains only value fields. Observers never receive a live
// connection, packet contents, authentication data, process path or rule payload.
type FlowSnapshot struct {
	ID          string     `json:"id"`
	Network     string     `json:"network"`
	Host        string     `json:"host,omitempty"`
	Destination netip.Addr `json:"destination,omitempty,omitzero"`
	Port        uint16     `json:"port"`
	Process     string     `json:"process,omitempty"`
	Rule        string     `json:"rule,omitempty"`
	Proxy       string     `json:"proxy,omitempty"`
	Upload      int64      `json:"uploadBytes"`
	Download    int64      `json:"downloadBytes"`
	Start       time.Time  `json:"startedAt"`
}

// SnapshotFlow samples a tracked connection without retaining the tracker.
func SnapshotFlow(c Tracker) FlowSnapshot {
	s := FlowSnapshot{ID: c.ID()}
	if i := c.Info(); i != nil {
		s.Start, s.Rule, s.Proxy = i.Start, i.Rule, i.Chain.Last()
		s.Upload, s.Download = i.UploadTotal.Load(), i.DownloadTotal.Load()
		if m := i.Metadata; m != nil {
			s.Network, s.Host, s.Process = m.NetWork.String(), m.Host, m.Process
			s.Destination, s.Port = m.DstIP, m.DstPort
		}
	}
	return s
}

// ObserveFlows registers one optional observer for tracker joins (opened=true)
// and leaves (opened=false). It returns nil if the slot is occupied or fn is nil.
// Callbacks run synchronously on the calling goroutine outside map locks. They
// must be fast, concurrency-safe and tolerate unpaired events at the boundaries
// of an observation. The idempotent stop function does not wait for callbacks
// already in flight and cannot detach a subsequent observer.
func (m *Manager) ObserveFlows(fn func(flow FlowSnapshot, opened bool)) (stop func()) {
	if fn == nil || !m.observer.CompareAndSwap(nil, &fn) {
		return nil
	}
	return func() { m.observer.CompareAndSwap(&fn, nil) }
}
