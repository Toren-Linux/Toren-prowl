package prowl

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

//go:embed dashboard.html
var dashboardHTML string

type modelStatusView struct {
	ID              string                   `json:"id"`
	Provider        string                   `json:"provider"`
	UpstreamModel   string                   `json:"upstream_model"`
	Enabled         bool                     `json:"enabled"`
	Tier            string                   `json:"tier,omitempty"`
	InputPrice1M    float64                  `json:"input_price_per_1m"`
	OutputPrice1M   float64                  `json:"output_price_per_1m"`
	Benchmarks      ArtificialAnalysisScores `json:"benchmarks,omitempty"`
	LatencyEWMAMS   float64                  `json:"latency_ewma_ms"`
	Samples         int                      `json:"samples"`
	DayCount        int                      `json:"day_count"`
	MaxDaily        int                      `json:"max_daily_requests"`
	RPMUsed         int                      `json:"rpm_used"`
	MaxRPM          int                      `json:"max_rpm"`
	CooldownSeconds int64                    `json:"cooldown_seconds"`
}

func (p *ProxyServer) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(dashboardHTML))
}

func (p *ProxyServer) handleAPIStatus(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	dayKey := now.UTC().Format("2006-01-02")

	p.router.mu.Lock()
	views := make([]modelStatusView, 0, len(p.router.pool))
	for _, m := range p.router.pool {
		rt := p.router.ensureRuntime(m.ID, dayKey)
		rt.pruneRPM(now)
		cd := int64(0)
		if now.Before(rt.cooldownUntil) {
			cd = int64(rt.cooldownUntil.Sub(now).Seconds()) + 1
		}
		views = append(views, modelStatusView{
			ID:              m.ID,
			Provider:        m.Provider,
			UpstreamModel:   m.UpstreamModel,
			Enabled:         m.Enabled,
			Tier:            m.Tier,
			InputPrice1M:    m.InputPricePer1M,
			OutputPrice1M:   m.OutputPricePer1M,
			Benchmarks:      m.Benchmarks,
			LatencyEWMAMS:   rt.latencyEWMA,
			Samples:         rt.samples,
			DayCount:        rt.dayCount,
			MaxDaily:        m.MaxDailyRequests,
			RPMUsed:         len(rt.rpmTimes),
			MaxRPM:          m.MaxRPM,
			CooldownSeconds: cd,
		})
	}
	p.router.mu.Unlock()

	var stats *IndexStats
	if p.idx != nil {
		if st, err := p.idx.Stats(r.Context()); err == nil {
			stats = &st
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"index":  stats,
		"models": views,
	})
}

func (p *ProxyServer) handleAPISearch(w http.ResponseWriter, r *http.Request) {
	if p.idx == nil {
		http.Error(w, "no project index attached (start with --root)", http.StatusServiceUnavailable)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	hits, err := p.idx.Search(r.Context(), q, limit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"hits": hits})
}

func (p *ProxyServer) handleAPIRoute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Prompt string `json:"prompt"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	dec, _, err := p.router.RouteTurn(body.Prompt)
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(dec)
}
