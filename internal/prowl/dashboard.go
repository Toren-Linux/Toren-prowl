package prowl

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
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
	Discovered      bool                     `json:"discovered,omitempty"`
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
	settings := p.router.settings
	views := make([]modelStatusView, 0, len(p.router.pool))
	for _, m := range p.router.pool {
		rt := p.router.ensureRuntime(m.ID, dayKey)
		rt.pruneRPM(now)
		cd := int64(0)
		if now.Before(rt.CooldownUntil) {
			cd = int64(rt.CooldownUntil.Sub(now).Seconds()) + 1
		}
		views = append(views, modelStatusView{
			ID:              m.ID,
			Provider:        m.Provider,
			UpstreamModel:   m.UpstreamModel,
			Enabled:         m.Enabled,
			Discovered:      m.Discovered,
			Tier:            m.Tier,
			InputPrice1M:    m.InputPricePer1M,
			OutputPrice1M:   m.OutputPricePer1M,
			Benchmarks:      m.Benchmarks,
			LatencyEWMAMS:   rt.LatencyEWMA,
			Samples:         rt.Samples,
			DayCount:        rt.DayCount,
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
		"index":    stats,
		"settings": settings,
		"models":   views,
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

func (p *ProxyServer) handleAPISettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var next RouterSettings
	if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	p.router.UpdateSettings(next)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(p.router.Settings())
}

func (p *ProxyServer) handleAPIModelToggle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := p.router.SetModelEnabled(body.ID, body.Enabled); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (p *ProxyServer) handleAPIClearCooldown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	_ = p.router.ClearCooldown(body.ID)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (p *ProxyServer) handleAPIResetStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	_ = p.router.ResetStats(body.ID)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (p *ProxyServer) handleAPIDiscoverOllama(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s := p.router.Settings()
	models, err := DiscoverOllama(r.Context(), s.OllamaURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	added := p.router.UpsertDiscoveredModels(models)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"found": len(models), "added": added})
}

func (p *ProxyServer) handleAPISyncBenchmarks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	scores, err := SyncArtificialAnalysis(r.Context(), p.aaURL)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	updated := p.router.UpdateBenchmarks(scores)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"fetched": len(scores), "updated": updated})
}

func (p *ProxyServer) handleAPISaveConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	path := p.cfgPath
	if path == "" {
		path = defaultConfigPath()
	}
	if path == "" {
		http.Error(w, "config path unavailable", http.StatusInternalServerError)
		return
	}
	s := p.router.Settings()
	cfg := Config{
		ListenAddr:            "127.0.0.1:4317",
		RouterEnabled:         boolPtr(s.RouterEnabled),
		PersistState:          boolPtr(s.PersistState),
		AutoDiscoverOllama:    boolPtr(s.AutoDiscoverOllama),
		OllamaURL:             s.OllamaURL,
		PinnedModel:           s.PinnedModel,
		ArtificialAnalysisURL: p.aaURL,
		Models:                p.router.ExportPool(),
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"saved": path})
}
