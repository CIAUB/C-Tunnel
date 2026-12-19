package webpanel

import (
	"fmt"
	"testing"
	"time"
)

func BenchmarkRecordTelemetry(b *testing.B) {
	views := make([]tunnelView, 64)
	for i := range views {
		views[i].Name = fmt.Sprint("t", i)
	}
	var s Server
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		now = now.Add(4 * time.Second)
		s.recordTelemetry(views, now, false)
	}
}
