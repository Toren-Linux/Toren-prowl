package prowl

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// DiscoverOllama queries a local Ollama instance (/api/tags) and returns
// ModelCandidate entries for installed models.
func DiscoverOllama(ctx context.Context, baseURL string) ([]ModelCandidate, error) {
	if baseURL == "" {
		baseURL = "http://127.0.0.1:11434"
	}
	baseURL = strings.TrimRight(baseURL, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/tags", nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ollama tags returned HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Models []struct {
			Name string `json:"name"`
			Size int64  `json:"size"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}

	out := make([]ModelCandidate, 0, len(parsed.Models))
	for _, m := range parsed.Models {
		if m.Name == "" {
			continue
		}
		out = append(out, ModelCandidate{
			ID:               "ollama/" + m.Name,
			Provider:         "ollama",
			BaseURL:          baseURL + "/v1",
			UpstreamModel:    m.Name,
			Enabled:          true,
			InputPricePer1M:  0,
			OutputPricePer1M: 0,
			Tier:             inferOllamaTier(m.Name, m.Size),
			Benchmarks:       inferOllamaBenchmarks(m.Name, m.Size),
		})
	}
	return out, nil
}

func inferOllamaTier(name string, size int64) string {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "70b") || strings.Contains(lower, "72b") || strings.Contains(lower, "32b") || size > 18*1024*1024*1024 {
		return "frontier"
	}
	if strings.Contains(lower, "14b") || strings.Contains(lower, "8b") || strings.Contains(lower, "7b") || size > 4*1024*1024*1024 {
		return "balanced"
	}
	return "fast"
}

func inferOllamaBenchmarks(name string, size int64) ArtificialAnalysisScores {
	lower := strings.ToLower(name)
	base := 56.0
	switch inferOllamaTier(name, size) {
	case "frontier":
		base = 76
	case "balanced":
		base = 64
	}
	scores := ArtificialAnalysisScores{
		Intelligence: base,
		Coding:       base,
		Math:         base - 2,
		Reasoning:    base,
	}
	if strings.Contains(lower, "coder") || strings.Contains(lower, "codestral") || strings.Contains(lower, "devstral") {
		scores.Coding += 10
	}
	if strings.Contains(lower, "r1") || strings.Contains(lower, "qwq") || strings.Contains(lower, "thinking") {
		scores.Reasoning += 10
		scores.Math += 10
	}
	return scores
}

// SyncArtificialAnalysis fetches benchmark scores from a JSON endpoint
// (supporting Artificial Analysis v2 API format or a simple map) and returns
// normalized 0..100 scores keyed by lowercase model slug/name.
func SyncArtificialAnalysis(ctx context.Context, endpoint string) (map[string]ArtificialAnalysisScores, error) {
	if endpoint == "" {
		endpoint = "https://artificialanalysis.ai/api/v2/data/llms/models"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if key := os.Getenv("ARTIFICIAL_ANALYSIS_API_KEY"); key != "" {
		req.Header.Set("x-api-key", key)
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("artificial analysis returned HTTP %d", resp.StatusCode)
	}

	var payload struct {
		Data []struct {
			Slug        string `json:"slug"`
			Name        string `json:"name"`
			Evaluations struct {
				Intelligence float64 `json:"artificial_analysis_intelligence_index"`
				Coding       float64 `json:"artificial_analysis_coding_index"`
				Math         float64 `json:"artificial_analysis_math_index"`
			} `json:"evaluations"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	out := map[string]ArtificialAnalysisScores{}
	for _, item := range payload.Data {
		sc := ArtificialAnalysisScores{
			Intelligence: item.Evaluations.Intelligence,
			Coding:       item.Evaluations.Coding,
			Math:         item.Evaluations.Math,
			Reasoning:    item.Evaluations.Intelligence,
		}
		if item.Slug != "" {
			out[strings.ToLower(item.Slug)] = sc
		}
		if item.Name != "" {
			out[strings.ToLower(item.Name)] = sc
		}
	}
	return out, nil
}
