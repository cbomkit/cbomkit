// Copyright (C) 2026 PQCA
// SPDX-License-Identifier: Apache-2.0

// Exports the tests of Betterleaks' default rules as JSON, for the CLI's conformance test.
//
// The tests live only in Betterleaks' Go sources; the rule file the CLI ships has none. They
// hold realistic-looking tokens, so they are exported at test time and never committed. Run from
// a Betterleaks checkout:
//
//	mkdir -p cmd/export-rule-tests && cp main.go cmd/export-rule-tests/
//	go run ./cmd/export-rule-tests rule-tests.json
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
	_ "github.com/betterleaks/betterleaks/v2/rules"
)

type expect struct {
	Secret string `json:"secret"`
}

type test struct {
	Name       string            `json:"name"`
	Mode       string            `json:"mode,omitempty"`
	Input      string            `json:"input"`
	Attributes map[string]string `json:"attributes,omitempty"`
	Expect     []expect          `json:"expect"`
}

type rule struct {
	ID    string `json:"id"`
	Tests []test `json:"tests"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: export-rule-tests OUT.json")
		os.Exit(2)
	}

	// Load the rule definitions registered by the imported rules package.
	cfg, err := rulebuilder.Config()
	if err != nil {
		panic(err)
	}

	// Keep the test inputs and expected secrets used by the Java conformance test.
	out := make([]rule, 0, len(cfg.Rules))
	for _, r := range cfg.Rules {
		e := rule{ID: r.ID, Tests: []test{}}
		for _, t := range r.Tests {
			x := test{Name: t.Name, Mode: t.Mode, Input: t.Input, Attributes: t.Attributes, Expect: []expect{}}
			for _, f := range t.Expect {
				x.Expect = append(x.Expect, expect{Secret: f.Secret})
			}

			// encoding/json would replace invalid UTF-8 and change the input.
			for _, s := range []string{t.Name, t.Input, t.Attributes["path"]} {
				if !utf8.ValidString(s) {
					panic(fmt.Sprintf("rule %q test %q: invalid UTF-8", r.ID, t.Name))
				}
			}

			e.Tests = append(e.Tests, x)
		}
		out = append(out, e)
	}

	// Finish encoding the entire suite before opening the output file.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		panic(err)
	}

	if err := os.WriteFile(os.Args[1], buf.Bytes(), 0o644); err != nil {
		panic(err)
	}
}
