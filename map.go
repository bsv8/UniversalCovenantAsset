package uca

import (
	"bytes"
	"errors"

	"github.com/bsv-blockchain/go-sdk/script"
)

type MAPField struct {
	Key   string
	Value []byte
}

func header(protocol string, version byte, role string) []MAPField {
	return []MAPField{
		{"app", []byte("uca")},
		{"standardVersion", []byte{1}},
		{"protocol", []byte(protocol)},
		{"version", []byte{version}},
		{"role", []byte(role)},
	}
}

// GenesisMAP constructs the unspendable declaration, separate from the contract.
func GenesisMAP(protocol string, version byte, fields ...MAPField) (*script.Script, error) {
	return declaration(protocol, version, "genesis", fields...)
}
func declaration(protocol string, version byte, role string, fields ...MAPField) (*script.Script, error) {
	s := script.Script{script.OpFALSE, script.OpRETURN}
	for _, v := range [][]byte{[]byte(mapAddress), []byte("SET")} {
		if err := s.AppendPushData(v); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	for _, f := range append(header(protocol, version, role), fields...) {
		if seen[f.Key] || !ident.MatchString(f.Key) {
			return nil, errors.New("invalid MAP key")
		}
		seen[f.Key] = true
		if err := s.AppendPushData([]byte(f.Key)); err != nil {
			return nil, err
		}
		if err := s.AppendPushData(f.Value); err != nil {
			return nil, err
		}
	}
	return &s, nil
}

// ReadMAP checks the ordered MAP suffix. The caller still verifies the full
// contract and issuance signature before trusting the values.
func ReadMAP(s *script.Script, protocol string, version byte, role string, keys ...string) (Asset, error) {
	bad := errors.New("unexpected UCA MAP")
	if s == nil || (role != "contract" && role != "genesis" && role != "burn") {
		return nil, bad
	}
	ops, e := script.DecodeScript(*s, script.DecodeOptionsParseOpReturn)
	h := header(protocol, version, role)
	i := len(ops) - 2*(len(h)+len(keys)) - 3
	if e != nil || i < 1 || ops[i].Op != script.OpRETURN || string(ops[i+1].Data) != mapAddress || string(ops[i+2].Data) != "SET" {
		return nil, bad
	}
	if role != "contract" && (i != 1 || ops[0].Op != script.OpFALSE) {
		return nil, bad
	}
	ops = ops[i+3:]
	for _, f := range h {
		if string(ops[0].Data) != f.Key || !bytes.Equal(ops[1].Data, f.Value) {
			return nil, bad
		}
		ops = ops[2:]
	}
	a := Asset{}
	for _, k := range keys {
		if string(ops[0].Data) != k || len(ops[1].Data) == 0 {
			return nil, bad
		}
		a[k] = ops[1].Data
		ops = ops[2:]
	}
	return a, nil
}
