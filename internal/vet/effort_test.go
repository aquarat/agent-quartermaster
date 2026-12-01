package vet

import (
	"encoding/json"
	"testing"

	"github.com/aquarat/agent-quartermaster/internal/vetapi"
)

// An effort that is not configured is not sent at all: the provider then applies the model's
// own default (decision 261201-100000-01), and an empty string never reaches a provider.
func TestEffortNotSentWhenUnset(t *testing.T) {
	cfg := &Config{
		Anthropic: &AnthropicConfig{Model: "claude-test-1", MaxTokens: 1024},
		OpenAI:    &OpenAIConfig{Model: "gpt-test-1", MaxOutputTokens: 1024},
	}
	for _, vs := range cfg.vetters() {
		if _, ok := vs.params["effort"]; ok {
			t.Errorf("%s: effort parameter %q set without configuration", vs.name, vs.params["effort"])
		}
		if _, ok := vs.params["reasoning_effort"]; ok {
			t.Errorf("%s: reasoning_effort parameter set without configuration", vs.name)
		}
		v := &vetter{vetterSettings: vs}
		body, err := v.buildBody(vs.model, vs.params, "system", "user")
		if err != nil {
			t.Fatal(err)
		}
		var b map[string]json.RawMessage
		if err := json.Unmarshal(body, &b); err != nil {
			t.Fatal(err)
		}
		switch vs.name {
		case vetapi.VetterAnthropic:
			var oc map[string]json.RawMessage
			if err := json.Unmarshal(b["output_config"], &oc); err != nil {
				t.Fatal(err)
			}
			if _, ok := oc["effort"]; ok {
				t.Errorf("anthropic body carries an effort: %s", b["output_config"])
			}
		case vetapi.VetterOpenAI:
			if _, ok := b["reasoning"]; ok {
				t.Errorf("openai body carries reasoning: %s", b["reasoning"])
			}
		}
	}
	// A configured level is sent as configured.
	cfg.Anthropic.Effort, cfg.OpenAI.ReasoningEffort = "xhigh", "minimal"
	for _, vs := range cfg.vetters() {
		v := &vetter{vetterSettings: vs}
		body, _ := v.buildBody(vs.model, vs.params, "s", "u")
		var b struct {
			OutputConfig struct {
				Effort string `json:"effort"`
			} `json:"output_config"`
			Reasoning struct {
				Effort string `json:"effort"`
			} `json:"reasoning"`
		}
		_ = json.Unmarshal(body, &b)
		if vs.name == vetapi.VetterAnthropic && b.OutputConfig.Effort != "xhigh" || vs.name == vetapi.VetterOpenAI && b.Reasoning.Effort != "minimal" {
			t.Errorf("%s: %s", vs.name, body)
		}
	}
}

// Without a configured limit, the model's default effort and high and above get room for
// thinking; lower efforts keep the small limits; explicit values win.
func TestCallLimitsFollowEffort(t *testing.T) {
	for _, c := range []struct {
		effort         string
		tokens, second int
	}{{"", 16000, 120}, {"high", 16000, 120}, {"xhigh", 16000, 120}, {"max", 16000, 120}, {"medium", 16000, 120}, {"low", 4096, 30}, {"minimal", 4096, 30}} {
		cfg := &Config{Anthropic: &AnthropicConfig{Model: "m", Effort: c.effort}, OpenAI: &OpenAIConfig{Model: "g", ReasoningEffort: c.effort, Key: "k"}}
		if err := cfg.check(); err != nil {
			t.Fatal(err)
		}
		if cfg.Anthropic.MaxTokens != c.tokens || cfg.Anthropic.TimeoutSeconds != c.second || cfg.OpenAI.MaxOutputTokens != c.tokens || cfg.OpenAI.TimeoutSeconds != c.second {
			t.Errorf("%q: %+v %+v", c.effort, cfg.Anthropic, cfg.OpenAI)
		}
	}
	cfg := &Config{Anthropic: &AnthropicConfig{Model: "m", MaxTokens: 2048, TimeoutSeconds: 45}}
	if err := cfg.check(); err != nil || cfg.Anthropic.MaxTokens != 2048 || cfg.Anthropic.TimeoutSeconds != 45 {
		t.Fatalf("explicit limits: %+v %v", cfg.Anthropic, err)
	}
}
