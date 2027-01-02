// Package uca assembles fixed-width asset templates and runs their Bitcoin Script handlers.
package uca

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/bsv-blockchain/go-sdk/script"
	assembly "github.com/bsv8/BitcoinScriptFunctions"
	"gopkg.in/yaml.v3"
)

type Field struct {
	Name, Type string
	Default    *string
	Length     int
}
type Method struct {
	Handler                 string
	Signer, Payee, Cosigner string
	Terminal                bool
	State                   []string
	Arguments               []string
}
type manifest struct {
	assembly.Options `yaml:",inline"`
	Controller       string
	CarrierField     string `yaml:"carrierField"`
	State            []Field
	Methods          map[int]Method
}
type method struct {
	Method
	fields []int // top-level indices in method state order
	args   []Field
	code   *script.Script
}
type Program struct {
	cosigner     []byte
	terminalID   int
	carrier      uint64
	balanceIndex int
	spec         manifest
	methods      []method
	owner        int
	issuer       int
	defaults     Asset
	layout       []mapField
	mapSize      int // encoded mutable MAP suffix
	variable     bool
	variableAt   int // offset of the last field's value push opcode
}

var ident = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_]{0,31}$")

func field(f Field) (Field, error) {
	if f.Type == "bytes" && f.Length > 1 && f.Length <= 512 {
		return f, nil
	}
	if f.Length != 0 {
		return f, fmt.Errorf("invalid length for %s", f.Type)
	}
	switch f.Type {
	case "string", "varbytes":
	case "uint8":
		f.Length = 1
	case "publicKey":
		f.Length = 33
	case "uint64":
		f.Length = 8
	case "bytes32":
		f.Length = 32
	case "bytes64":
		f.Length = 64
	default:
		return f, fmt.Errorf("unsupported type %q", f.Type)
	}
	return f, nil
}

// Load accepts a directory containing manifest and one lower-case ASM file per handler.
func Load(files fs.FS) (*Program, error) {
	b, e := fs.ReadFile(files, "manifest")
	if e != nil {
		return nil, e
	}
	var m manifest
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if e = d.Decode(&m); e != nil {
		return nil, e
	}
	if d.Decode(new(any)) != io.EOF || len(m.State) == 0 || len(m.State) > 16 || len(m.Methods) == 0 || len(m.Methods) > 16 {
		return nil, fmt.Errorf("invalid manifest")
	}
	p := &Program{spec: m, issuer: -1, owner: -1, defaults: Asset{}}
	controller := m.Controller
	if controller == "" {
		controller = "owner"
	}
	seen := map[string]bool{}
	for i, f := range m.State {
		if !ident.MatchString(f.Name) || seen[f.Name] {
			return nil, fmt.Errorf("invalid field %q", f.Name)
		}
		seen[f.Name] = true
		f, e = field(f)
		if e != nil {
			return nil, e
		}
		if f.Type == "varbytes" {
			if i != len(m.State)-1 {
				return nil, fmt.Errorf("varbytes must be the final state field")
			}
			p.variable = true
		}
		if f.Name == "issuer" && f.Type == "publicKey" {
			p.issuer = i
		}
		if f.Name == controller && f.Type == "publicKey" {
			p.owner = i
		}
		p.spec.State[i] = f
		if f.Default != nil {
			raw := *f.Default
			var v []byte
			switch f.Type {
			case "string":
				v = []byte(raw)
			case "uint8", "uint64":
				n, err := strconv.ParseUint(raw, 10, 8*f.Length)
				if err != nil {
					return nil, err
				}
				v = make([]byte, f.Length)
				for j := range v {
					v[j] = byte(n >> (8 * j))
				}
			default:
				v, e = hex.DecodeString(raw)
				if e != nil {
					return nil, e
				}
			}
			if _, err := resolve(f, v); err != nil {
				return nil, err
			}
			p.defaults[f.Name] = v
		}
	}
	if m.CarrierField != "" {
		p.balanceIndex = slices.IndexFunc(m.State, func(f Field) bool { return f.Name == m.CarrierField && f.Type == "uint64" })
		if p.balanceIndex < 0 {
			return nil, fmt.Errorf("carrierField must name a uint64 field")
		}
	}
	if p.owner < 0 {
		return nil, fmt.Errorf("controller publicKey required")
	}
	for i := 0; i < len(m.Methods); i++ {
		v := m.Methods[i]
		if !ident.MatchString(v.Handler) || len(v.Arguments) > 16 {
			return nil, fmt.Errorf("invalid or missing handler %d", i)
		}
		if v.Terminal && (len(p.defaults["protocol"]) == 0 || len(p.defaults["version"]) != 1) {
			return nil, fmt.Errorf("terminal requires protocol/version defaults")
		}
		for _, name := range []string{v.Signer, v.Payee, v.Cosigner} {
			if name != "" && slices.IndexFunc(m.State, func(f Field) bool { return f.Name == name && f.Type == "publicKey" }) < 0 {
				return nil, fmt.Errorf("invalid key field %q", name)
			}
		}
		if v.Terminal && v.Payee != "" {
			return nil, fmt.Errorf("terminal has no successor payment")
		}
		h := method{Method: v}
		for _, name := range v.State {
			idx := slices.IndexFunc(m.State, func(f Field) bool { return f.Name == name })
			if idx < 0 || slices.Contains(h.fields, idx) {
				return nil, fmt.Errorf("%s: unknown or repeated state field %q", v.Handler, name)
			}
			h.fields = append(h.fields, idx)
		}
		for j, a := range v.Arguments {
			if a == "string" || (a == "varbytes" && (!p.variable || j != len(v.Arguments)-1)) {
				return nil, fmt.Errorf("arguments must be fixed width or end with varbytes in a variable program")
			}
			f, e := field(Field{Type: a})
			if e != nil {
				return nil, e
			}
			h.args = append(h.args, f)
		}
		src, e := m.ExpandChecked(files, strings.ToLower(v.Handler)+".bsf", len(h.fields)+len(h.args), len(h.fields)+2)
		if e != nil {
			return nil, e
		}
		h.code, e = compileASM(src, len(h.fields)+len(h.args), len(h.fields)+2)
		if e != nil {
			return nil, fmt.Errorf("%s: %w", v.Handler, e)
		}
		p.methods = append(p.methods, h)
	}
	return p, nil
}

// Keep the single-owner profile's opcode set. BSF verifies all stack effects.
func compileASM(src string, depth, want int) (*script.Script, error) {
	for _, op := range strings.Fields(src) {
		switch op {
		case "OP_IF", "OP_ELSE", "OP_ENDIF", "OP_DROP", "OP_VERIFY", "OP_DUP", "OP_NIP", "OP_CAT", "OP_NUM2BIN", "OP_GREATERTHAN", "OP_ADD", "OP_SUB", "OP_EQUAL", "OP_SWAP", "OP_SPLIT", "OP_ROT", "OP_BIN2NUM", "OP_HASH256", "OP_1ADD", "OP_TOALTSTACK", "OP_FROMALTSTACK", "OP_PICK":
		default:
			if _, ok := assembly.Number(op); !ok {
				return nil, fmt.Errorf("unsupported opcode %q", op)
			}
		}
	}
	code, err := assembly.Compile(src, depth, want, 256)
	if err != nil {
		return nil, err
	}
	return &code, nil
}

// Describe prints the resolved layout and the actual handler bytecode.
func (p *Program) Describe() string {
	var b strings.Builder
	for i, f := range p.spec.State {
		fmt.Fprintf(&b, "%s %s", f.Name, f.Type)
		if f.Default != nil {
			fmt.Fprintf(&b, " default=%s", *f.Default)
		}
		if p.layout != nil {
			fmt.Fprintf(&b, " MAP @%d (%d bytes)", p.layout[i].offset, f.Length)
		}
		b.WriteByte('\n')
	}
	for i, h := range p.methods {
		fmt.Fprintf(&b, "  %d %s(%s) state=[%s] %s\n", i, h.Handler, strings.Join(h.Arguments, ", "), strings.Join(h.State, ", "), h.code.String())
	}
	return b.String()
}
