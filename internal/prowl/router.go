package prowl

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ArtificialAnalysisScores holds optional benchmark scores (0..100 scale)
// from Artificial Analysis for a model.
type ArtificialAnalysisScores struct {
	Intelligence float64 `json:"intelligence,omitempty"`
	Coding       float64 `json:"coding,omitempty"`
	Math         float64 `json:"math,omitempty"`
	Reasoning    float64 `json:"reasoning,omitempty"`
}

// ModelCandidate describes one model in the user's routing pool.
type ModelCandidate struct {
	ID               string                   `json:"id"`
	Provider         string                   `json:"provider"` // openai | anthropic | openrouter | google | ollama | custom
	BaseURL          string                   `json:"base_url"`
	APIKeyEnv        string                   `json:"api_key_env,omitempty"`
	APIKey           string                   `json:"api_key,omitempty"`
	UpstreamModel    string                   `json:"upstream_model"`
	Enabled          bool                     `json:"enabled"`
	InputPricePer1M  float64                  `json:"input_price_per_1m"`
	OutputPricePer1M float64                  `json:"output_price_per_1m"`
	MaxRPM           int                      `json:"max_rpm,omitempty"`
	MaxDailyRequests int                      `json:"max_daily_requests,omitempty"`
	Tier             string                   `json:"tier,omitempty"` // fast | balanced | frontier
	Discovered       bool                     `json:"discovered,omitempty"`
	Benchmarks       ArtificialAnalysisScores `json:"benchmarks,omitempty"`
}

// RouterSettings holds user-controllable on/off switches for the router.
type RouterSettings struct {
	RouterEnabled      bool   `json:"router_enabled"`
	PersistState       bool   `json:"persist_state"`
	AutoDiscoverOllama bool   `json:"auto_discover_ollama"`
	OllamaURL          string `json:"ollama_url"`
	PinnedModel        string `json:"pinned_model"`
}

// RouteDecision explains which model was chosen and why.
type RouteDecision struct {
	Classification Classification `json:"classification"`
	Selected       ModelCandidate `json:"selected"`
	Score          float64        `json:"score"`
	Reason         string         `json:"reason"`
	Alternatives   []string       `json:"alternatives,omitempty"`
}

type modelRuntime struct {
	LatencyEWMA   float64     `json:"latency_ewma_ms"`
	Samples       int         `json:"samples"`
	Failures      int         `json:"failures"`
	CooldownUntil time.Time   `json:"cooldown_until,omitempty"`
	DayKey        string      `json:"day_key,omitempty"`
	DayCount      int         `json:"day_count"`
	rpmTimes      []time.Time // in-memory sliding 1m window
}

// Router performs Zero-LLM pool routing using classification, live latency,
// quotas, cooldowns, pricing, and optional Artificial Analysis scores.
type Router struct {
	mu        sync.Mutex
	pool      []ModelCandidate
	runtime   map[string]*modelRuntime
	settings  RouterSettings
	statePath string
}

// NewRouter creates a Router for the given model pool.
func NewRouter(pool []ModelCandidate) *Router {
	copied := make([]ModelCandidate, len(pool))
	copy(copied, pool)
	return &Router{
		pool:    copied,
		runtime: map[string]*modelRuntime{},
		settings: RouterSettings{
			RouterEnabled:      true,
			PersistState:       true,
			AutoDiscoverOllama: true,
			OllamaURL:          "http://127.0.0.1:11434",
		},
	}
}

// AttachStateFile loads persisted runtime state (if PersistState is enabled)
// and persists future latency, quota, and cooldown updates to path.
func (r *Router) AttachStateFile(path string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statePath = path
	if !r.settings.PersistState || path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var saved map[string]*modelRuntime
	if err := json.Unmarshal(b, &saved); err != nil {
		return err
	}
	for id, rt := range saved {
		if rt != nil {
			r.runtime[id] = rt
		}
	}
	return nil
}

// Settings returns the current router control settings.
func (r *Router) Settings() RouterSettings {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.settings
}

// UpdateSettings updates router control flags and persists state if enabled.
func (r *Router) UpdateSettings(s RouterSettings) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.OllamaURL == "" {
		s.OllamaURL = r.settings.OllamaURL
	}
	r.settings = s
	r.saveStateLocked()
}

// SetModelEnabled enables or disables a model in the pool.
func (r *Router) SetModelEnabled(id string, enabled bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.pool {
		if r.pool[i].ID == id {
			r.pool[i].Enabled = enabled
			return nil
		}
	}
	return fmt.Errorf("model %q not found", id)
}

// ClearCooldown clears cooldown/failure state for id (or all models if id == "").
func (r *Router) ClearCooldown(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id == "" {
		for _, rt := range r.runtime {
			rt.CooldownUntil = time.Time{}
			rt.Failures = 0
		}
		r.saveStateLocked()
		return nil
	}
	rt, ok := r.runtime[id]
	if !ok {
		return nil
	}
	rt.CooldownUntil = time.Time{}
	rt.Failures = 0
	r.saveStateLocked()
	return nil
}

// ResetStats clears latency, quota, and cooldown counters for id (or all if id == "").
func (r *Router) ResetStats(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id == "" {
		r.runtime = map[string]*modelRuntime{}
	} else {
		delete(r.runtime, id)
	}
	r.saveStateLocked()
	return nil
}

// UpsertDiscoveredModels adds newly discovered models (e.g., from Ollama)
// without overwriting user-configured models or their enabled flags.
func (r *Router) UpsertDiscoveredModels(models []ModelCandidate) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing := map[string]bool{}
	for _, m := range r.pool {
		existing[m.ID] = true
	}
	added := 0
	for _, m := range models {
		if existing[m.ID] {
			continue
		}
		m.Discovered = true
		r.pool = append(r.pool, m)
		existing[m.ID] = true
		added++
	}
	return added
}

// UpdateBenchmarks updates matching models' ArtificialAnalysisScores.
func (r *Router) UpdateBenchmarks(scores map[string]ArtificialAnalysisScores) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	updated := 0
	for i := range r.pool {
		key1 := strings.ToLower(r.pool[i].UpstreamModel)
		key2 := strings.ToLower(r.pool[i].ID)
		if sc, ok := scores[key1]; ok {
			r.pool[i].Benchmarks = sc
			updated++
		} else if sc, ok := scores[key2]; ok {
			r.pool[i].Benchmarks = sc
			updated++
		}
	}
	return updated
}

// ExportPool returns a copy of the current model pool.
func (r *Router) ExportPool() []ModelCandidate {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ModelCandidate, len(r.pool))
	copy(out, r.pool)
	return out
}

// RouteTurn classifies the latest turn (capped at 24 KiB) and picks the best
// available model plus ordered fallbacks.
func (r *Router) RouteTurn(latestTurn string) (RouteDecision, []ModelCandidate, error) {
	cls := Classify(latestTurn)
	return r.Select(time.Now(), cls)
}

// Select scores enabled models and returns the top choice plus ordered fallbacks.
func (r *Router) Select(now time.Time, cls Classification) (RouteDecision, []ModelCandidate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	type scored struct {
		cand   ModelCandidate
		score  float64
		reason string
	}
	var available []scored
	dayKey := now.UTC().Format("2006-01-02")

	for _, m := range r.pool {
		if !m.Enabled {
			continue
		}
		rt := r.ensureRuntime(m.ID, dayKey)
		if now.Before(rt.CooldownUntil) {
			continue
		}
		rt.pruneRPM(now)
		if m.MaxRPM > 0 && len(rt.rpmTimes) >= m.MaxRPM {
			continue
		}
		if m.MaxDailyRequests > 0 && rt.DayCount >= m.MaxDailyRequests {
			continue
		}

		sc, reason := scoreCandidate(m, rt, cls)
		if r.settings.PinnedModel != "" && m.ID == r.settings.PinnedModel {
			sc += 10000
			reason = "pinned_model=" + m.ID
		}
		available = append(available, scored{cand: m, score: sc, reason: reason})
	}

	if len(available) == 0 {
		return RouteDecision{}, nil, errors.New("prowl router: no enabled models available (all in cooldown or over quota)")
	}

	sort.Slice(available, func(i, j int) bool {
		if available[i].score == available[j].score {
			return available[i].cand.ID < available[j].cand.ID
		}
		return available[i].score > available[j].score
	})

	ordered := make([]ModelCandidate, len(available))
	var alts []string
	for i, item := range available {
		ordered[i] = item.cand
		if i > 0 {
			alts = append(alts, item.cand.ID)
		}
	}

	best := available[0]
	return RouteDecision{
		Classification: cls,
		Selected:       best.cand,
		Score:          math.Round(best.score*100) / 100,
		Reason:         best.reason,
		Alternatives:   alts,
	}, ordered, nil
}

// RecordDispatch records an outgoing request against RPM/daily quotas.
func (r *Router) RecordDispatch(modelID string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rt := r.ensureRuntime(modelID, now.UTC().Format("2006-01-02"))
	rt.rpmTimes = append(rt.rpmTimes, now)
	rt.DayCount++
	r.saveStateLocked()
}

// RecordSuccess updates the EWMA latency and resets failure/cooldown state.
func (r *Router) RecordSuccess(modelID string, latency time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rt := r.ensureRuntime(modelID, time.Now().UTC().Format("2006-01-02"))
	ms := float64(latency.Milliseconds())
	if ms < 1 {
		ms = 1
	}
	if rt.Samples == 0 {
		rt.LatencyEWMA = ms
	} else {
		rt.LatencyEWMA = 0.7*rt.LatencyEWMA + 0.3*ms
	}
	rt.Samples++
	rt.Failures = 0
	rt.CooldownUntil = time.Time{}
	r.saveStateLocked()
}

// RecordFailure puts a model into exponential cooldown on 429/5xx/transport errors.
func (r *Router) RecordFailure(modelID string, statusCode int, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rt := r.ensureRuntime(modelID, now.UTC().Format("2006-01-02"))
	rt.Failures++
	backoff := 15 * time.Second
	if statusCode == 429 {
		backoff = 30 * time.Second
	}
	for i := 1; i < rt.Failures && backoff < 5*time.Minute; i++ {
		backoff *= 2
	}
	if backoff > 5*time.Minute {
		backoff = 5 * time.Minute
	}
	rt.CooldownUntil = now.Add(backoff)
	r.saveStateLocked()
}

func (r *Router) saveStateLocked() {
	if !r.settings.PersistState || r.statePath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(r.statePath), 0o755); err != nil {
		return
	}
	b, err := json.MarshalIndent(r.runtime, "", "  ")
	if err != nil {
		return
	}
	tmp := r.statePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, r.statePath)
}

func (r *Router) ensureRuntime(id, dayKey string) *modelRuntime {
	rt, ok := r.runtime[id]
	if !ok {
		rt = &modelRuntime{DayKey: dayKey}
		r.runtime[id] = rt
		return rt
	}
	if rt.DayKey != dayKey {
		rt.DayKey = dayKey
		rt.DayCount = 0
	}
	return rt
}

func (rt *modelRuntime) pruneRPM(now time.Time) {
	cutoff := now.Add(-time.Minute)
	n := 0
	for _, ts := range rt.rpmTimes {
		if ts.After(cutoff) {
			rt.rpmTimes[n] = ts
			n++
		}
	}
	rt.rpmTimes = rt.rpmTimes[:n]
}

func scoreCandidate(m ModelCandidate, rt *modelRuntime, cls Classification) (float64, string) {
	quality := benchmarkForDomain(m, cls.Domain)

	qualityWeight, priceWeight, latencyWeight := 0.8, 1.5, 0.015
	switch cls.Effort {
	case EffortHigh:
		qualityWeight, priceWeight, latencyWeight = 1.4, 0.35, 0.006
	case EffortLow:
		qualityWeight, priceWeight, latencyWeight = 0.45, 2.5, 0.025
	}

	blendedPrice := m.InputPricePer1M + 2.0*m.OutputPricePer1M
	pricePenalty := blendedPrice * priceWeight

	latencyPenalty := 0.0
	if rt.Samples > 0 {
		latencyPenalty = (rt.LatencyEWMA / 100.0) * (latencyWeight * 100.0)
	}

	quotaBonus := 0.0
	if m.MaxRPM > 0 {
		headroom := float64(m.MaxRPM-len(rt.rpmTimes)) / float64(m.MaxRPM)
		quotaBonus += headroom * 5.0
	}

	score := quality*qualityWeight + quotaBonus - pricePenalty - latencyPenalty
	reason := fmt.Sprintf("domain=%s effort=%s quality=%.1f price_pen=%.1f lat_pen=%.1f",
		cls.Domain, cls.Effort, quality, pricePenalty, latencyPenalty)
	return score, reason
}

func benchmarkForDomain(m ModelCandidate, domain Domain) float64 {
	b := m.Benchmarks
	var v float64
	switch domain {
	case DomainCoding, DomainAgentic:
		v = firstPositive(b.Coding, b.Intelligence)
	case DomainMath:
		v = firstPositive(b.Math, b.Reasoning, b.Intelligence)
	case DomainReasoning, DomainResearch:
		v = firstPositive(b.Reasoning, b.Intelligence)
	default:
		v = b.Intelligence
	}
	if v > 0 {
		return v
	}
	switch m.Tier {
	case "frontier":
		return 82
	case "balanced":
		return 68
	case "fast":
		return 55
	default:
		return 60
	}
}

func firstPositive(vals ...float64) float64 {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}
