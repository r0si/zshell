package malleable

import (
	"testing"
)

// TestValidateRequestHeaderPool proves the pool grammar is enforced at load:
// "Name: value" with safe characters, nothing else.
func TestValidateRequestHeaderPool(t *testing.T) {
	valid := &ProfileV2{Name: "t", RequestHeaderPool: []string{"X-Trace: abc", "X-Req: a:b"}}
	if err := ValidateProfileV2(valid); err != nil {
		t.Fatalf("valid pool rejected: %v", err)
	}
	for _, pool := range [][]string{
		{"nogood"},
		{":noval"},
		{"noname:"},
		{"X-Evil: a\r\nb"},
		{"X-`q`: v"},
	} {
		p := &ProfileV2{Name: "t", RequestHeaderPool: pool}
		if err := ValidateProfileV2(p); err == nil {
			t.Fatalf("pool %q accepted, want reject", pool)
		}
	}
}

// TestValidateProfileV2RejectsHeaderInjectionAndBadTransforms proves header
// values / user agents cannot carry CR/LF (which would split HTTP headers),
// strrep must be "old:new", and non-mask transform values cannot contain the
// wire separator ';'.
func TestValidateProfileV2RejectsHeaderInjectionAndBadTransforms(t *testing.T) {
	for name, p := range map[string]*ProfileV2{
		"header value newline": {Name: "t", Headers: map[string]string{"X-Test": "a\nb"}},
		"header value cr":      {Name: "t", Headers: map[string]string{"X-Test": "a\r\nb"}},
		"header value tab":     {Name: "t", Headers: map[string]string{"X-Test": "a\tb"}},
		"header name space":    {Name: "t", Headers: map[string]string{"X Test": "v"}},
		"request header nl":    {Name: "t", RequestHeaders: map[string]string{"X-Test": "a\nb"}},
		"user agent newline":   {Name: "t", UserAgent: "UA\r\nX-Injected: 1"},
		"user agents newline":  {Name: "t", UserAgents: []string{"Mozilla/5.0\nX: y"}},
		"strrep no colon":      {Name: "t", ServerOutput: []StepV2{{Type: "strrep", Value: "abc"}}},
		"strrep empty old":     {Name: "t", ServerOutput: []StepV2{{Type: "strrep", Value: ":x"}}},
		"strrep empty new":     {Name: "t", ServerOutput: []StepV2{{Type: "strrep", Value: "x:"}}},
		"strrep both empty":    {Name: "t", ServerOutput: []StepV2{{Type: "strrep", Value: ":"}}},
		"append semicolon":     {Name: "t", ServerOutput: []StepV2{{Type: "append", Value: "a;b"}}},
		"placement strrep bad": {Name: "t", Placements: []PlacementV2{{Target: "query:q", Chain: "strrep:ab"}}},
	} {
		if err := ValidateProfileV2(p); err == nil {
			t.Fatalf("%s: profile accepted, want reject", name)
		}
	}
	// mask legitimately contains ';' as "key;offset".
	okMask := &ProfileV2{Name: "t", ServerOutput: []StepV2{{Type: "mask", Value: "secret;3"}}}
	if err := ValidateProfileV2(okMask); err != nil {
		t.Fatalf("mask with offset rejected: %v", err)
	}
	okStrrep := &ProfileV2{Name: "t", ServerOutput: []StepV2{{Type: "strrep", Value: "a:b"}}}
	if err := ValidateProfileV2(okStrrep); err != nil {
		t.Fatalf("valid strrep rejected: %v", err)
	}
}
