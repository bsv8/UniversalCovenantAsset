// Package record handles signed, complete MAP snapshots, independent of covenants.
package record

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	tx "github.com/bsv-blockchain/go-sdk/transaction"
	"gopkg.in/yaml.v3"
)

var ErrInvalid = errors.New("invalid signed MAP record")
var protocolName = regexp.MustCompile("^[a-z][a-z0-9_]{0,31}$")

//go:embed kmp/manifest
var kmp []byte

func KMP() (*Program, error) { return Load(kmp) }

//go:embed kmf/manifest
var kmf []byte

func KMF() (*Program, error) { return Load(kmf) }

type Program struct {
	prefix script.Script
	text   bool
}
type Snapshot struct {
	Author   string
	Revision int64
	Fields   map[string]string
}

func Load(raw []byte) (*Program, error) {
	var spec struct {
		Kind, Protocol string
		Version        uint8
		Dynamic        struct{ Key, Value string }
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if err := d.Decode(&spec); err != nil {
		return nil, err
	}
	if d.Decode(new(any)) != io.EOF || spec.Kind != "record" || !protocolName.MatchString(spec.Protocol) || spec.Version == 0 || spec.Dynamic.Key != "string" || (spec.Dynamic.Value != "string" && spec.Dynamic.Value != "bytes") {
		return nil, ErrInvalid
	}
	p := &Program{text: spec.Dynamic.Value == "string", prefix: script.Script{0, script.OpRETURN}}
	err := p.prefix.AppendPushDataStrings([]string{"1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5", "SET", "app", "keymaster", "protocol", spec.Protocol, "version", strconv.Itoa(int(spec.Version))})
	return p, err
}
func (p *Program) Matches(t *tx.Transaction) bool {
	return t != nil && len(t.Outputs) > 0 && t.Outputs[0] != nil && t.Outputs[0].LockingScript != nil && bytes.HasPrefix(*t.Outputs[0].LockingScript, p.prefix)
}
func validKey(k string) bool {
	switch k {
	case "app", "protocol", "version", "author", "revision", "signature":
		return false
	}
	return k != "" && utf8.ValidString(k) && !strings.ContainsRune(k, 0) && !strings.HasPrefix(k, ".") && !strings.HasSuffix(k, ".") && !strings.Contains(k, "..")
}

func (p *Program) encode(s Snapshot, signature []byte) (*script.Script, error) {
	key, e := hex.DecodeString(s.Author)
	if e != nil || len(key) != 33 || s.Author != strings.ToLower(s.Author) || s.Revision <= 0 || len(signature) != 64 {
		return nil, ErrInvalid
	}
	if _, e = ec.ParsePubKey(key); e != nil {
		return nil, ErrInvalid
	}
	lock := slices.Clone(p.prefix)
	fields := []string{"author", s.Author, "revision", strconv.FormatInt(s.Revision, 10)}
	for _, k := range slices.Sorted(maps.Keys(s.Fields)) {
		v := s.Fields[k]
		if !validKey(k) || p.text && (!utf8.ValidString(v) || strings.ContainsRune(v, 0)) {
			return nil, ErrInvalid
		}
		fields = append(fields, k, v)
	}
	fields = append(fields, "signature", hex.EncodeToString(signature))
	if e = lock.AppendPushDataStrings(fields); e != nil {
		return nil, e
	}
	return &lock, nil
}

// Template reserves the exact output size before funding and signing.
func (p *Program) Template(s Snapshot) (*script.Script, error) { return p.encode(s, make([]byte, 64)) }

func digest(t *tx.Transaction, network string, placeholder *script.Script) ([32]byte, error) {
	var zero [32]byte
	if len(t.Inputs) == 0 || len(t.Outputs) == 0 || t.Outputs[0].Satoshis != 0 {
		return zero, ErrInvalid
	}
	var n byte
	switch network {
	case "test":
		n = 1
	case "main":
	default:
		return zero, ErrInvalid
	}
	copyTx, err := tx.NewTransactionFromBytes(t.Bytes())
	if err != nil {
		return zero, err
	}
	for _, in := range copyTx.Inputs {
		in.UnlockingScript = &script.Script{}
	}
	copyTx.Outputs[0].LockingScript = placeholder
	tag := sha256.Sum256([]byte("keymaster.map.record.v1"))
	return sha256.Sum256(append(append(append(tag[:], tag[:]...), n), copyTx.Bytes()...)), nil
}

// Sign returns the signed output script. Funding inputs must be signed afterwards.
func (p *Program) Sign(t *tx.Transaction, network string, s Snapshot, key *ec.PrivateKey) (*script.Script, error) {
	placeholder, e := p.Template(s)
	if e != nil || key == nil || s.Author != hex.EncodeToString(key.PubKey().Compressed()) || !p.Matches(t) || !bytes.Equal(*t.Outputs[0].LockingScript, *placeholder) {
		return nil, ErrInvalid
	}
	h, e := digest(t, network, placeholder)
	if e != nil {
		return nil, e
	}
	sig, e := key.Sign(h[:])
	if e != nil {
		return nil, e
	}
	raw := make([]byte, 64)
	sig.R.FillBytes(raw[:32])
	sig.S.FillBytes(raw[32:])
	return p.encode(s, raw)
}

func (p *Program) Verify(t *tx.Transaction, network string) (Snapshot, error) {
	var bad Snapshot
	if !p.Matches(t) {
		return bad, ErrInvalid
	}
	lock := t.Outputs[0].LockingScript
	pos := len(p.prefix)
	read := func() (string, error) {
		op, e := lock.ReadOp(&pos)
		if e != nil || op.Op > script.OpPUSHDATA4 {
			return "", ErrInvalid
		}
		return string(op.Data), nil
	}
	s := Snapshot{Fields: map[string]string{}}
	var sig []byte
	for pos < len(*lock) {
		k, e := read()
		if e != nil {
			return bad, e
		}
		v, e := read()
		if e != nil {
			return bad, e
		}
		switch k {
		case "author":
			s.Author = v
		case "revision":
			s.Revision, e = strconv.ParseInt(v, 10, 64)
		case "signature":
			sig, e = hex.DecodeString(v)
		default:
			s.Fields[k] = v
		}
		if e != nil {
			return bad, ErrInvalid
		}
	}
	// Exact re-encoding rejects duplicates, alternate ordering and non-minimal pushes.
	canonical, e := p.encode(s, sig)
	if e != nil || !bytes.Equal(*canonical, *lock) {
		return bad, ErrInvalid
	}
	placeholder, e := p.Template(s)
	if e != nil {
		return bad, e
	}
	h, e := digest(t, network, placeholder)
	if e != nil {
		return bad, e
	}
	b, _ := hex.DecodeString(s.Author)
	pub, e := ec.ParsePubKey(b)
	if e != nil {
		return bad, ErrInvalid
	}
	signature := ec.Signature{R: new(big.Int).SetBytes(sig[:32]), S: new(big.Int).SetBytes(sig[32:])}
	if signature.S.Cmp(new(big.Int).Rsh(ec.S256().N, 1)) > 0 || !signature.Verify(h[:], pub) {
		return bad, ErrInvalid
	}
	return s, nil
}

//go:embed revision/manifest
var revisionManifest []byte

// Revision signs complete replacement resources. The index resolves authorship.
func Revision() (*Program, error) { return Load(revisionManifest) }
