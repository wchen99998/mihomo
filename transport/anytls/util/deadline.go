package util

import (
	"time"
)

func NewDeadlineWatcher(ddl time.Duration, timeOut func()) (done func()) {
	t := time.AfterFunc(ddl, timeOut)
	return func() {
		t.Stop()
	}
}
