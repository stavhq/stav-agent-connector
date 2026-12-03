// Package definition reads and checks a definition file (PROTOCOL.md § Versions, and
// definitions/v1.json): what a task template may hold, the access codes, the lists the result
// frame uses, the release edges and the views.
//
// The reader is strict. A missing key, an extra key, a key given twice, a null, or a value of the
// wrong kind is refused, and so is any value this code cannot apply as written.
package definition

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/stavhq/stav-agent-connector/definitions"
	"github.com/stavhq/stav-agent-connector/internal/strictjson"
)

// Format is the value of a definition's "format" key.
const Format = "stav-agent-definition"

// Protocol is the protocol version this code implements.
const Protocol = 3

// Definition is a parsed definition file.
type Definition struct {
	Format            string         `json:"format"`
	Version           string         `json:"version"`
	Protocol          int            `json:"protocol"`
	Promises          []string       `json:"promises"`
	Template          Template       `json:"template"`
	Fields            Fields         `json:"fields"`
	CodeIndex         CodeIndexRules `json:"code_index"`
	AccessCodes       []AccessCode   `json:"access_codes"`
	UnclassifiedBands []string       `json:"unclassified_bands"`
	States            States         `json:"states"`
	CannotReasons     []string       `json:"cannot_reasons"`
	BudgetParts       []string       `json:"budget_parts"`
	WaitingReasons    []string       `json:"waiting_reasons"`
	Waits             Waits          `json:"waits"`
	ErrorCodes        []string       `json:"error_codes"`
	ReleaseEdges      ReleaseEdges   `json:"release_edges_seconds"`
	Views             Views          `json:"views"`
	Limits            Limits         `json:"limits"`

	raw    []byte
	sha256 string

	fieldName  *regexp.Regexp
	enumItem   *regexp.Regexp
	inputName  *regexp.Regexp
	filePath   *regexp.Regexp
	symbolName *regexp.Regexp
}

type Template struct {
	Keys     []string       `json:"keys"`
	Required []string       `json:"required"`
	Task     TemplateTask   `json:"task"`
	Inputs   TemplateInputs `json:"inputs"`
	Code     MaxItems       `json:"code"`
	Needs    MaxItems       `json:"needs"`
	Answer   TemplateAnswer `json:"answer"`
	Budget   TemplateBudget `json:"budget"`
}

type TemplateTask struct {
	MinChars int `json:"min_chars"`
	MaxChars int `json:"max_chars"`
}

type TemplateInputs struct {
	MaxItems    int      `json:"max_items"`
	NamePattern string   `json:"name_pattern"`
	Types       []string `json:"types"`
}

type MaxItems struct {
	MaxItems int `json:"max_items"`
}

type TemplateAnswer struct {
	MinFields int `json:"min_fields"`
	MaxFields int `json:"max_fields"`
}

type TemplateBudget struct {
	Keys []string `json:"keys"`
}

type Fields struct {
	NamePattern  string     `json:"name_pattern"`
	Types        FieldTypes `json:"types"`
	OptionalKeys []string   `json:"optional_keys"`
}

// FieldTypes is the closed set of field types. A definition with another type is refused: this
// code would not know its number of possible values.
type FieldTypes struct {
	Bool BoolType `json:"bool"`
	Int  IntType  `json:"int"`
	Enum EnumType `json:"enum"`
	Code CodeType `json:"code"`
}

type BoolType struct {
	Keys   []string `json:"keys"`
	Values string   `json:"values"`
}

type IntType struct {
	Keys     []string `json:"keys"`
	Values   string   `json:"values"`
	MinValue int64    `json:"min_value"`
	MaxValue int64    `json:"max_value"`
	MaxRange int64    `json:"max_range"`
}

type EnumType struct {
	Keys        []string `json:"keys"`
	Values      string   `json:"values"`
	MinItems    int      `json:"min_items"`
	MaxItems    int      `json:"max_items"`
	ItemPattern string   `json:"item_pattern"`
}

type CodeType struct {
	Keys   []string `json:"keys"`
	Values string   `json:"values"`
	Kinds  []string `json:"kinds"`
}

type CodeIndexRules struct {
	FilePattern   string `json:"file_pattern"`
	SymbolPattern string `json:"symbol_pattern"`
	MaxFiles      int    `json:"max_files"`
	MaxSymbols    int    `json:"max_symbols"`
}

type AccessCode struct {
	Code      string `json:"code"`
	Forbidden bool   `json:"forbidden"`
}

type States struct {
	Running []string `json:"running"`
	End     []string `json:"end"`
}

type Waits struct {
	MaxPerTask      int   `json:"max_per_task"`
	MaxTotalSeconds int64 `json:"max_total_seconds"`
}

type ReleaseEdges struct {
	First              []int64 `json:"first"`
	ThenEvery          int64   `json:"then_every"`
	ResultGraceSeconds int64   `json:"result_grace_seconds"`
}

// Views are the banded values a coding agent sees for each counter of a finished task.
type Views struct {
	ModelCalls []int64  `json:"model_calls"`
	ToolCalls  []int64  `json:"tool_calls"`
	SubAgents  []int64  `json:"sub_agents"`
	TokensK    []int64  `json:"tokens_k"`
	Cost       CostView `json:"cost"`
}

type CostView struct {
	Rule   string `json:"rule"`
	Values int64  `json:"values"`
}

type Limits struct {
	ConnectorFrameBytes int64 `json:"connector_frame_bytes"`
	BrokerFrameBytes    int64 `json:"broker_frame_bytes"`
	FieldsPerTask       int64 `json:"fields_per_task"`
	BitsPerTask         int64 `json:"bits_per_task"`
	BitsPerHour         int64 `json:"bits_per_hour"`
}

var (
	versionPattern = regexp.MustCompile(`^[0-9]{1,16}$`)
	accessPattern  = regexp.MustCompile(`^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`)
	listItem       = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,63}$`)
	budgetPart     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
)

// Parse reads and checks a definition file. raw must be the exact file bytes: the definition's id
// is their SHA-256.
func Parse(raw []byte) (*Definition, error) {
	tree, err := strictjson.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("definition: %w", err)
	}
	d := &Definition{}
	if err := strictjson.Decode(tree, d); err != nil {
		return nil, fmt.Errorf("definition: %w", err)
	}
	if err := d.check(); err != nil {
		return nil, fmt.Errorf("definition: %w", err)
	}
	d.raw = slices.Clone(raw)
	sum := sha256.Sum256(raw)
	d.sha256 = hex.EncodeToString(sum[:])
	return d, nil
}

// V1 parses the embedded definition version "1".
func V1() (*Definition, error) {
	return Parse(definitions.V1)
}

// Raw returns a copy of the exact file bytes.
func (d *Definition) Raw() []byte { return slices.Clone(d.raw) }

// SHA256 is the definition's id in a hello: the SHA-256 of its exact bytes, lowercase hex.
func (d *Definition) SHA256() string { return d.sha256 }

// FieldNameOK reports whether s is a valid answer field name.
func (d *Definition) FieldNameOK(s string) bool { return d.fieldName.MatchString(s) }

// EnumValueOK reports whether s is a valid enum value.
func (d *Definition) EnumValueOK(s string) bool { return d.enumItem.MatchString(s) }

// InputNameOK reports whether s is a valid input name.
func (d *Definition) InputNameOK(s string) bool { return d.inputName.MatchString(s) }

// CodeFileOK reports whether s is a valid code index path (the pattern, no
// backslash, and no part that is exactly "..").
func (d *Definition) CodeFileOK(s string) bool {
	return d.filePath.MatchString(s) && !strings.Contains(s, `\`) && !slices.Contains(strings.Split(s, "/"), "..")
}

// CodeSymbolOK reports whether s is a valid code index symbol.
func (d *Definition) CodeSymbolOK(s string) bool { return d.symbolName.MatchString(s) }

// AllowedAccessCodes returns the access codes that are not forbidden, in file order. Their
// number is A in PROTOCOL.md § Bits.
func (d *Definition) AllowedAccessCodes() []string {
	var out []string
	for _, a := range d.AccessCodes {
		if !a.Forbidden {
			out = append(out, a.Code)
		}
	}
	return out
}

// AccessCode returns the access code named c and whether it is on the list.
func (d *Definition) AccessCode(c string) (AccessCode, bool) {
	for _, a := range d.AccessCodes {
		if a.Code == c {
			return a, true
		}
	}
	return AccessCode{}, false
}

func (d *Definition) check() error {
	if d.Format != Format {
		return fmt.Errorf("format must be %q", Format)
	}
	if !versionPattern.MatchString(d.Version) {
		return errors.New("version must be a string of 1 to 16 digits")
	}
	if d.Protocol != Protocol {
		return fmt.Errorf("protocol must be %d", Protocol)
	}
	if len(d.Promises) == 0 {
		return errors.New("promises must not be empty")
	}

	var err error
	compile := func(name, pattern string) *regexp.Regexp {
		if err != nil {
			return nil
		}
		re, e := regexp.Compile(pattern)
		// No backslash and no group: escapes like \d and \w, and (?…) syntax, mean different
		// things in RE2 and Python's re (PROTOCOL.md § Versions).
		if e != nil || len(pattern) < 2 || pattern[0] != '^' || pattern[len(pattern)-1] != '$' ||
			strings.ContainsAny(pattern, `\()`) {
			err = fmt.Errorf("%s: must be an anchored regular expression", name)
			return nil
		}
		return re
	}
	d.fieldName = compile("fields.name_pattern", d.Fields.NamePattern)
	d.enumItem = compile("fields.types.enum.item_pattern", d.Fields.Types.Enum.ItemPattern)
	d.inputName = compile("template.inputs.name_pattern", d.Template.Inputs.NamePattern)
	d.filePath = compile("code_index.file_pattern", d.CodeIndex.FilePattern)
	d.symbolName = compile("code_index.symbol_pattern", d.CodeIndex.SymbolPattern)
	if err != nil {
		return err
	}

	// Template.
	t := d.Template
	if !slices.Equal(t.Keys, []string{"task", "inputs", "code", "needs", "answer", "budget"}) {
		return errors.New("template.keys must be task, inputs, code, needs, answer, budget")
	}
	if !slices.Equal(t.Required, []string{"task", "answer"}) {
		return errors.New("template.required must be task, answer")
	}
	if t.Task.MinChars < 1 || t.Task.MaxChars < t.Task.MinChars {
		return errors.New("template.task: 1 <= min_chars <= max_chars")
	}
	if t.Inputs.MaxItems < 0 || t.Code.MaxItems < 0 || t.Needs.MaxItems < 0 {
		return errors.New("template: max_items must be 0 or more")
	}
	if !subsetOf(t.Inputs.Types, []string{"bool", "int", "enum", "code"}) || !unique(t.Inputs.Types) {
		return errors.New("template.inputs.types: field types, no repeats")
	}
	if t.Answer.MinFields < 1 || t.Answer.MaxFields < t.Answer.MinFields {
		return errors.New("template.answer: 1 <= min_fields <= max_fields")
	}
	if int64(t.Answer.MaxFields) != d.Limits.FieldsPerTask {
		return errors.New("template.answer.max_fields must equal limits.fields_per_task")
	}
	if !nonEmptyUnique(t.Budget.Keys) {
		return errors.New("template.budget.keys: not empty, no repeats")
	}

	// Field types: their keys are what this code implements.
	ft := d.Fields.Types
	if len(ft.Bool.Keys) != 0 ||
		!slices.Equal(ft.Int.Keys, []string{"min", "max"}) ||
		!slices.Equal(ft.Enum.Keys, []string{"values"}) ||
		!slices.Equal(ft.Code.Keys, []string{"kind"}) ||
		!slices.Equal(ft.Code.Kinds, []string{"file", "symbol", "location"}) ||
		!slices.Equal(d.Fields.OptionalKeys, []string{"nullable"}) {
		return errors.New("fields.types: keys differ from the field types this code implements")
	}
	if ft.Int.MinValue < -strictjson.MaxSafeInt || ft.Int.MaxValue > strictjson.MaxSafeInt ||
		ft.Int.MinValue > ft.Int.MaxValue || ft.Int.MaxRange < 0 {
		return errors.New("fields.types.int: bad limits")
	}
	if ft.Enum.MinItems < 1 || ft.Enum.MaxItems < ft.Enum.MinItems {
		return errors.New("fields.types.enum: 1 <= min_items <= max_items")
	}

	// Code index rules.
	if d.CodeIndex.MaxFiles < 0 || d.CodeIndex.MaxSymbols < 0 {
		return errors.New("code_index: limits must be 0 or more")
	}

	// Access codes.
	if len(d.AccessCodes) == 0 {
		return errors.New("access_codes must not be empty")
	}
	seen := map[string]bool{}
	for _, a := range d.AccessCodes {
		if !accessPattern.MatchString(a.Code) || seen[a.Code] {
			return fmt.Errorf("access_codes: bad or repeated code %q", a.Code)
		}
		seen[a.Code] = true
	}

	// Closed lists.
	lists := []struct {
		name  string
		items []string
		re    *regexp.Regexp
	}{
		{"unclassified_bands", d.UnclassifiedBands, listItem},
		{"states.running", d.States.Running, listItem},
		{"states.end", d.States.End, listItem},
		{"cannot_reasons", d.CannotReasons, listItem},
		{"budget_parts", d.BudgetParts, budgetPart},
		{"waiting_reasons", d.WaitingReasons, listItem},
		{"error_codes", d.ErrorCodes, listItem},
	}
	for _, l := range lists {
		if !nonEmptyUnique(l.items) {
			return fmt.Errorf("%s: not empty, no repeats", l.name)
		}
		for _, s := range l.items {
			if !l.re.MatchString(s) {
				return fmt.Errorf("%s: bad item %q", l.name, s)
			}
		}
	}
	if !slices.Equal(d.States.End, []string{"done", "cannot", "failed"}) {
		return errors.New("states.end must be done, cannot, failed")
	}
	// N_end counts no_access and budget apart from the other cannot reasons (C - 2).
	if !slices.Contains(d.CannotReasons, "no_access") || !slices.Contains(d.CannotReasons, "budget") {
		return errors.New("cannot_reasons must hold no_access and budget")
	}

	// Waits: the outcome allowance in PROTOCOL.md counts up to two waits (1 + W + W^2).
	if d.Waits.MaxPerTask != 2 {
		return errors.New("waits.max_per_task must be 2: the outcome allowance counts up to two waits")
	}
	if d.Waits.MaxTotalSeconds < 0 || d.Waits.MaxTotalSeconds > 1<<40 {
		return errors.New("waits.max_total_seconds: out of range")
	}

	// Release edges.
	re := d.ReleaseEdges
	if len(re.First) == 0 || !strictlyIncreasing(re.First) || re.First[0] <= 0 {
		return errors.New("release_edges_seconds.first: positive, strictly increasing, not empty")
	}
	if re.ThenEvery <= 0 || re.ThenEvery > 1<<40 || re.First[len(re.First)-1] > 1<<40 {
		return errors.New("release_edges_seconds.then_every: out of range")
	}
	if re.ResultGraceSeconds < 0 || re.ResultGraceSeconds > 1<<40 {
		return errors.New("release_edges_seconds.result_grace_seconds: out of range")
	}

	// Views.
	for name, v := range map[string][]int64{
		"model_calls": d.Views.ModelCalls, "tool_calls": d.Views.ToolCalls,
		"sub_agents": d.Views.SubAgents, "tokens_k": d.Views.TokensK,
	} {
		if len(v) == 0 || !strictlyIncreasing(v) || v[0] < 0 {
			return fmt.Errorf("views.%s: 0 or more, strictly increasing, not empty", name)
		}
	}
	if d.Views.Cost.Values < 1 {
		return errors.New("views.cost.values must be 1 or more")
	}

	// Limits.
	l := d.Limits
	if l.ConnectorFrameBytes <= 0 || l.BrokerFrameBytes <= 0 || l.FieldsPerTask <= 0 ||
		l.BitsPerTask <= 0 || l.BitsPerHour <= 0 {
		return errors.New("limits: out of range")
	}
	return nil
}

func unique(items []string) bool {
	seen := map[string]bool{}
	for _, s := range items {
		if seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}

func nonEmptyUnique(items []string) bool { return len(items) > 0 && unique(items) }

func subsetOf(items, of []string) bool {
	for _, s := range items {
		if !slices.Contains(of, s) {
			return false
		}
	}
	return true
}

func strictlyIncreasing(v []int64) bool {
	for i := 1; i < len(v); i++ {
		if v[i] <= v[i-1] {
			return false
		}
	}
	return true
}
