//go:build mac_ne || ios_ne

package statistic

import "testing"

func TestEmbeddedTrafficUsesTotalsOnly(t *testing.T) {
	m := DefaultManager
	if !m.disableSampler {
		t.Fatal("embedded runtime has enabled the rate sampler")
	}
	beforeUp, beforeDown := m.Total()
	beforeCount := m.ConnCount()
	for range 1000 {
		m.PushUploaded(5)
		m.PushDownloaded(7)
	}
	up, down := m.Total()
	if up-beforeUp != 5000 || down-beforeDown != 7000 || m.ConnCount() != beforeCount {
		t.Fatal("wrong totals")
	}
	if m.uploadTemp.Load() != 0 || m.downloadTemp.Load() != 0 || m.active.Load() || len(m.wakeCh) != 0 {
		t.Fatal("rate sampler received work")
	}
}
