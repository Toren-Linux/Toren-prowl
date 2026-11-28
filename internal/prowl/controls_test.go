package prowl

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

func TestRouterStatePersistenceAndControls(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "router_state.json")
	pool := []ModelCandidate{
		{ID: "m1", Provider: "openai", UpstreamModel: "gpt-4.1-mini", Enabled: true, Tier: "fast"},
		{ID: "m2", Provider: "anthropic", UpstreamModel: "claude-sonnet-4-5", Enabled: true, Tier: "frontier"},
	}

	r1 := NewRouter(pool)
	if err := r1.AttachStateFile(statePath); err != nil {
		t.Fatal(err)
	}
	r1.RecordSuccess("m1", 120*time.Millisecond)
	r1.RecordFailure("m2", 429, time.Now())

	// New Router instance must load persisted EWMA latency & cooldown.
	r2 := NewRouter(pool)
	if err := r2.AttachStateFile(statePath); err != nil {
		t.Fatal(err)
	}
	dec, _, err := r2.Select(time.Now(), Classification{Domain: DomainCoding, Effort: EffortHigh})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Selected.ID != "m1" {
		t.Fatalf("expected m1 while m2 cooldown persisted, got %s", dec.Selected.ID)
	}

	// Clear cooldown and pin m2.
	_ = r2.ClearCooldown("m2")
	s := r2.Settings()
	s.PinnedModel = "m2"
	r2.UpdateSettings(s)
	dec2, _, err := r2.Select(time.Now(), Classification{Domain: DomainGeneral, Effort: EffortLow})
	if err != nil || dec2.Selected.ID != "m2" {
		t.Fatalf("expected pinned m2, got %+v (err=%v)", dec2, err)
	}

	// Disable m2 -> falls back to m1.
	if err := r2.SetModelEnabled("m2", false); err != nil {
		t.Fatal(err)
	}
	dec3, _, err := r2.Select(time.Now(), Classification{Domain: DomainGeneral, Effort: EffortLow})
	if err != nil || dec3.Selected.ID != "m1" {
		t.Fatalf("expected m1 after disabling m2, got %+v (err=%v)", dec3, err)
	}
}

func TestOllamaDiscoveryAndProxyControls(t *testing.T) {
	ollamaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			_, _ = w.Write([]byte(`{"models":[{"name":"qwen2.5-coder:7b","size":4700000000}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer ollamaSrv.Close()

	models, err := DiscoverOllama(context.Background(), ollamaSrv.URL)
	if err != nil || len(models) != 1 || models[0].ID != "ollama/qwen2.5-coder:7b" {
		t.Fatalf("unexpected ollama discovery: %+v (err=%v)", models, err)
	}

	r := NewRouter([]ModelCandidate{{ID: "m1", Provider: "openai", BaseURL: ollamaSrv.URL, UpstreamModel: "gpt-4.1-mini", Enabled: true}})
	p := NewProxyServer(r)

	// Toggle router_enabled=false via HTTP control API.
	req := httptest.NewRequest(http.MethodPost, "/api/router/settings", bytes.NewBufferString(`{"router_enabled":false,"persist_state":false,"auto_discover_ollama":false}`))
	rec := httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings update failed: %d %s", rec.Code, rec.Body.String())
	}
	if r.Settings().RouterEnabled {
		t.Fatal("expected RouterEnabled=false after API toggle")
	}
}
