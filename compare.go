package main

import (
	"context"
	"sort"
	"time"
)

type comparisonRow struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Kind        string       `json:"kind"`
	Ports       string       `json:"ports"`
	Group       string       `json:"group"`
	Measurement *measurement `json:"measurement,omitempty"`
	ConnectMS   float64      `json:"connectMs,omitempty"`
	Attempts    int          `json:"attempts,omitempty"`
	Successes   int          `json:"successes,omitempty"`
	Error       string       `json:"error,omitempty"`
}

func rankComparison(rows []comparisonRow) {
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		if (a.Error == "") != (b.Error == "") {
			return a.Error == ""
		}
		if a.Error != "" {
			return false
		}
		if a.Measurement != nil && b.Measurement != nil {
			if a.Measurement.Lost != b.Measurement.Lost {
				return a.Measurement.Lost < b.Measurement.Lost
			}
			if a.Measurement.RTT != b.Measurement.RTT {
				return a.Measurement.RTT < b.Measurement.RTT
			}
			return a.Measurement.Mbps > b.Measurement.Mbps
		}
		if a.Successes != b.Successes {
			return a.Successes > b.Successes
		}
		return a.ConnectMS < b.ConnectMS
	})
}

func (n *node) compare(ctx context.Context) []comparisonRow {
	ctx, cancel := context.WithTimeout(ctx, 110*time.Second)
	defer cancel()
	rows := []comparisonRow{}
	for _, s := range n.snapshot() {
		row := comparisonRow{ID: s.ID, Name: s.Name, Kind: s.Kind, Ports: s.Ports, Group: "network"}
		if s.Kind == sshIPv6 || s.stream() {
			row.Group = "stream"
		}
		n.mu.Lock()
		probe := n.probes[s.ID]
		stream := n.tlsLinks[s.ID]
		streamEnabled := stream != nil && stream.config.Enabled && n.c.Role == "iran"
		n.mu.Unlock()
		switch {
		case ctx.Err() != nil:
			row.Error = "مهلت گزارش تمام شد"
		case streamEnabled:
			row.Attempts = 3
			var samples []float64
			for range row.Attempts {
				sampleCtx, stop := context.WithTimeout(ctx, 5*time.Second)
				ms, err := stream.check(sampleCtx)
				stop()
				if err == nil {
					samples = append(samples, ms)
				}
			}
			row.Successes = len(samples)
			if len(samples) == 0 {
				row.Error = "پاسخی دریافت نشد"
			} else {
				sort.Float64s(samples)
				row.ConnectMS = (samples[(len(samples)-1)/2] + samples[len(samples)/2]) / 2
			}
		case probe != nil:
			a, b := s.ips(n.c.Role)
			m, err := measureContext(ctx, a, b)
			if err != nil {
				row.Error = err.Error()
			} else {
				row.Measurement = &m
			}
		case s.Kind == sshIPv6:
			row.Error = "سنجش قابل مقایسه برای این اتصال در دسترس نیست"
		default:
			row.Error = "تونل فعال نیست"
		}
		rows = append(rows, row)
	}
	rankComparison(rows)
	return rows
}
