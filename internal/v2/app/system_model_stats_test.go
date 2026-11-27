package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type stubModelStatsStore struct {
	Store
	items []ModelStats
}

func (s *stubModelStatsStore) QueueStats(context.Context, time.Time, time.Time) (QueueStats, error) {
	return QueueStats{}, nil
}

func (s *stubModelStatsStore) ThroughputStats(context.Context, time.Time, time.Time) (ThroughputStats, error) {
	return ThroughputStats{}, nil
}

func (s *stubModelStatsStore) ModelStats(context.Context, time.Time, time.Time) ([]ModelStats, error) {
	return s.items, nil
}

func (s *stubModelStatsStore) DatabaseStats(context.Context) (DatabaseStats, error) {
	return DatabaseStats{}, nil
}

func TestModelStatsAggregatedHealthMatchesIndexedEndpoints(t *testing.T) {
	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer healthySrv.Close()

	unhealthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unhealthySrv.Close()

	svc := &Service{
		store: &stubModelStatsStore{
			items: []ModelStats{
				{Name: "laya-jev-score", Calls: 5, AvgLatencyMS: 1200},
				{Name: "laya-jev-role", Calls: 2, AvgLatencyMS: 500},
			},
		},
		modelEndpoints: []ModelEndpoint{
			{Name: "laya-jev-score[0]", HealthURL: healthySrv.URL},
			{Name: "laya-jev-score[1]", HealthURL: unhealthySrv.URL},
			{Name: "laya-jev-role", HealthURL: healthySrv.URL},
		},
	}

	got := svc.modelStats(time.Now().Add(-5*time.Minute), time.Now())
	byName := map[string]ModelStats{}
	for _, m := range got {
		byName[m.Name] = m
	}

	if !byName["laya-jev-score"].Healthy {
		t.Fatalf("expected aggregated laya-jev-score healthy=true when laya-jev-score[0] is healthy, got %+v", byName["laya-jev-score"])
	}
	if !byName["laya-jev-score[0]"].Healthy || byName["laya-jev-score[1]"].Healthy {
		t.Fatalf("unexpected per-backend health: [0]=%v [1]=%v", byName["laya-jev-score[0]"].Healthy, byName["laya-jev-score[1]"].Healthy)
	}

	// All indexed backends unhealthy => aggregated row must stay unhealthy.
	svc.modelEndpoints[0].HealthURL = unhealthySrv.URL
	gotDown := svc.modelStats(time.Now().Add(-5*time.Minute), time.Now())
	for _, m := range gotDown {
		if m.Name == "laya-jev-score" && m.Healthy {
			t.Fatalf("expected aggregated laya-jev-score healthy=false when all backends are down")
		}
	}
}
