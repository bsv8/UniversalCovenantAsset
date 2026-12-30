// Package merkle compiles trusted two-position registry manifests and native
// Bitcoin Script handlers for UCA. The single-owner loader is independent.
package merkle

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	assembly "github.com/bsv8/BitcoinScriptFunctions"
	uca "github.com/bsv8/UniversalCovenantAsset"
	"gopkg.in/yaml.v3"
)

type field struct {
	Name, Type, Default string
	offset, width       int
	fromMap             bool
}

type method struct {
	Handler, First, Second string
	Inputs                 []string
}

type schema struct {
	assembly.Options `yaml:",inline"`
	State, Arguments []field
	Tree             struct {
		Depth, Counter, Root, Count, Proof string
		Leaf                               []field
	}
	Methods map[int]method
}

type Program struct {
	spec                       schema
	proof, publicKey, payment  script.Script
	fields                     map[string]field
	layout                     []byte
	counter, root, count       int
	first, second, header, key int
	depth                      uint8
	empty                      []byte
	zeros                      [33]Hash
	handlers                   []script.Script
	registry                   uca.Registry
}

var ident = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_]{0,31}$")
var le = binary.LittleEndian

func width(t string) int {
	return map[string]int{"publicKey": 33, "uint64": 8, "bytes32": 32, "uint8": 1, "bool": 1}[t]
}

func Load(files fs.FS, values map[string][]byte) (*Program, error) {
	data, e := fs.ReadFile(files, "manifest")
	if e != nil {
		return nil, e
	}
	p := &Program{fields: make(map[string]field), key: -1}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if e = dec.Decode(&p.spec); e != nil {
		return nil, e
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, fmt.Errorf("expected one manifest")
	}
	if e = p.bind(values); e != nil {
		return nil, e
	}
	if p.spec.Constants == nil {
		p.spec.Constants = map[string]int{}
	}
	for k, v := range map[string]int{"maxDepth": int(p.depth), "leafBytes": len(p.empty)} {
		if _, ok := p.spec.Constants[k]; ok {
			return nil, fmt.Errorf("reserved binding %s", k)
		}
		p.spec.Constants[k] = v
	}
	proof := p.spec.Tree.Proof
	if proof == "" {
		proof = "std/merkle/update.bsf"
	}
	rawProof, err := p.spec.ExpandChecked(files, proof, 6, 3)
	if err != nil {
		return nil, err
	}
	p.proof, err = assembly.Compile(rawProof, 6, 3, 65535)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", proof, err)
	}
	for _, part := range []struct {
		name string
		dest *script.Script
	}{{"std/signature/public-key.bsf", &p.publicKey}, {"std/payment/p2pkh.bsf", &p.payment}} {
		code, err := p.spec.Assemble(files, part.name)
		if err != nil {
			return nil, err
		}
		if len(*code) == 0 {
			return nil, fmt.Errorf("empty template %s", part.name)
		}
		*part.dest = *code
	}
	methods := p.spec.Methods
	if len(methods) == 0 || len(methods) > 16 {
		return nil, fmt.Errorf("expected 1..16 methods")
	}
	seen := map[string]bool{}
	for i := 0; i < len(methods); i++ {
		m := methods[i]
		name := strings.ToLower(m.Handler)
		validFirst := m.First == "" || (m.First == "append" && m.Second == "")
		validSecond := m.Second == "" || m.Second == "existing" || m.Second == "allocate"
		if !ident.MatchString(name) || seen[name] || !validFirst || !validSecond {
			return nil, fmt.Errorf("invalid method %d", i)
		}
		seen[name] = true
		raw, e := p.spec.ExpandChecked(files, name+".bsf", len(m.Inputs), len(m.Inputs)+2*len(p.spec.Tree.Leaf)+4)
		if e != nil {
			return nil, e
		}
		ops, e := assembly.Compile(raw, len(m.Inputs), len(m.Inputs)+2*len(p.spec.Tree.Leaf)+4, 512)
		if e != nil {
			return nil, fmt.Errorf("%s: %w", name, e)
		}
		h, e := p.branch(m, ops)
		if e != nil {
			return nil, fmt.Errorf("%s: %w", name, e)
		}
		p.handlers = append(p.handlers, h)
	}
	p.registry = uca.Registry{Handler: p.handler(), MapSize: len(p.layout)}
	if _, e = p.registry.Lock(p.layout); e != nil {
		return nil, e
	}
	return p, nil
}

func (p *Program) bind(values map[string][]byte) error {
	tree := p.spec.Tree
	fs := p.spec.State
	n := len(fs)
	if n < 4 || n > 32 || fs[n-3].Name != tree.Counter || fs[n-2].Name != tree.Root || fs[n-1].Name != tree.Count {
		return fmt.Errorf("state must end with counter, root, count")
	}
	var data script.Script
	for i, f := range fs {
		if !ident.MatchString(f.Name) || p.fields[f.Name].Name != "" {
			return fmt.Errorf("bad state field %q", f.Name)
		}
		v, ok := values[f.Name]
		f.width = width(f.Type)
		if i >= n-3 {
			if ok || f.Default != "" {
				return fmt.Errorf("dynamic field %s", f.Name)
			}
			v = make([]byte, f.width)
		} else if !ok {
			switch f.Type {
			case "string":
				v = []byte(f.Default)
			case "uint8":
				num, e := strconv.ParseUint(f.Default, 10, 8)
				if e != nil {
					return e
				}
				v = []byte{byte(num)}
			default:
				return fmt.Errorf("missing field %s", f.Name)
			}
		} else if f.Default != "" {
			return fmt.Errorf("cannot override %s", f.Name)
		}
		if f.Type == "string" && utf8.Valid(v) && len(v) <= 255 {
			f.width = len(v)
		}
		if f.width == 0 || len(v) != f.width || f.Type == "bool" && v[0] > 1 {
			return fmt.Errorf("invalid %s", f.Name)
		}
		if f.Type == "publicKey" {
			if _, e := ec.ParsePubKey(v); e != nil {
				return e
			}
		}
		if e := data.AppendPushData([]byte(f.Name)); e != nil {
			return e
		}
		if e := data.AppendPushData(v); e != nil {
			return e
		}
		f.fromMap = true
		f.offset = len(data) - f.width
		p.fields[f.Name] = f
	}
	for k := range values {
		if _, ok := p.fields[k]; !ok {
			return fmt.Errorf("unknown state field %s", k)
		}
	}
	p.layout = data
	roles := map[string]string{tree.Counter: "uint64", tree.Root: "bytes32", tree.Count: "uint64", tree.Depth: "uint8"}
	if len(roles) != 4 {
		return fmt.Errorf("registry roles must reference distinct fields")
	}
	for name, t := range roles {
		if p.fields[name].Type != t {
			return fmt.Errorf("expected %s: %s", name, t)
		}
	}
	p.depth = data[p.fields[tree.Depth].offset]
	if p.depth > 32 {
		return fmt.Errorf("max depth is 32")
	}
	p.counter = p.fields[tree.Counter].offset
	p.root = p.fields[tree.Root].offset
	p.count = p.fields[tree.Count].offset
	pos := 9
	if len(tree.Leaf) == 0 || len(tree.Leaf) > 8 || len(p.spec.Arguments) > 16 {
		return fmt.Errorf("invalid record size")
	}
	for _, group := range []struct {
		prefix string
		fields []field
	}{{"", p.spec.Arguments}, {"a.", tree.Leaf}, {"b.", tree.Leaf}} {
		for j, f := range group.fields {
			key := group.prefix + f.Name
			if !ident.MatchString(f.Name) || p.fields[key].Name != "" || f.Default != "" || f.Type != "publicKey" && f.Type != "uint64" {
				return fmt.Errorf("invalid record field %s", key)
			}
			if group.prefix == "" && f.Type == "publicKey" {
				if p.key >= 0 {
					return fmt.Errorf("only one public key argument supported")
				}
				p.key = pos
			}
			f.offset = pos
			f.width = width(f.Type)
			pos += f.width
			if group.prefix == "" {
				group.fields[j] = f
			}
			p.fields[key] = f
		}
		switch group.prefix {
		case "":
			p.first = pos
		case "a.":
			p.second = pos
		}
	}
	p.header = pos
	p.empty = make([]byte, p.second-p.first)
	if len(p.empty) == 64 {
		return fmt.Errorf("leaf and node lengths must differ")
	}
	p.zeros = emptyRoots(p.empty)
	return nil
}
