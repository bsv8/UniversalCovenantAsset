package uca

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/debug"
	f "github.com/bsv-blockchain/go-sdk/script/interpreter/scriptflag"
	tx "github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	"github.com/bsv-blockchain/go-sdk/transaction/template/p2pkh"
)

// WithCarrier binds the amount to this program without restricting the terminal payout.
func (p *Program) WithCarrier(value uint64) *Program {
	q := *p
	q.carrier = value
	return &q
}

// WithCosignedBurn restricts the program to one terminal method, one
// input and one net payment to the authenticated role after the burn marker.
func (p *Program) WithCosignedBurn(id int, key []byte) (*Program, error) {
	if id < 0 || id >= len(p.methods) || !p.methods[id].Terminal || slices.ContainsFunc(p.methods, func(m method) bool { return m.Cosigner != "" }) || len(key) != 33 || p.carrier == 0 || p.carrier > 2100000000000000 {
		return nil, errors.New("invalid cosigned burn parameters")
	}
	if _, err := ec.ParsePubKey(key); err != nil {
		return nil, err
	}
	q := *p
	q.cosigner = bytes.Clone(key)
	q.terminalID = id
	return &q, nil
}

const maxCarrier = 2100000000000000

func (p *Program) amount(a Asset) uint64 {
	if field := p.spec.CarrierField; field != "" {
		return binary.LittleEndian.Uint64(a[field])
	}
	return p.value()
}
func (p *Program) value() uint64 {
	if p.carrier == 0 {
		return 1
	}
	return p.carrier
}

type Asset map[string][]byte
type Result struct {
	Next    Asset
	Payment uint64
	// 0: no asset signature, 1: configured signer, 2: issuer for a terminal method.
	Authorization byte
	Outputs       []*tx.TransactionOutput
}

func validateFields(fields []Field, data []byte) error {
	if len(data) != width(fields) {
		return errors.New("wrong payload length")
	}
	for _, f := range fields {
		v := data[:f.Length]
		data = data[f.Length:]
		switch f.Type {
		case "publicKey":
			if _, e := ec.ParsePubKey(v); e != nil {
				return e
			}
		case "uint64":
			if binary.LittleEndian.Uint64(v) >= 1<<53 {
				return errors.New("integer exceeds supported range")
			}
		}
	}
	return nil
}
func resolve(f Field, v []byte) (Field, error) {
	if f.Type == "varbytes" {
		if len(v) == 0 || len(v) > maxVariableBytes {
			return f, fmt.Errorf("invalid varbytes length for %s", f.Name)
		}
		f.Length = len(v)
	}
	if f.Type == "string" {
		if len(v) == 0 || len(v) > 255 || !utf8.Valid(v) {
			return f, fmt.Errorf("invalid string %s", f.Name)
		}
		f.Length = len(v)
	}
	return f, validateFields([]Field{f}, v)
}

// Defaults are applied only at issuance. Reads never silently fill missing values.
func (p *Program) New(values Asset) (Asset, error) {
	a := Asset{}
	for _, src := range []Asset{p.defaults, values} {
		for k, v := range src {
			a[k] = bytes.Clone(v)
		}
	}
	_, err := p.bind(a)
	return a, err
}
func (p *Program) bind(a Asset) (*Program, error) {
	if role, ok := a["role"]; ok && string(role) != "contract" {
		return nil, errors.New("invalid contract role")
	}
	if len(a) != len(p.spec.State) {
		return nil, errors.New("wrong state fields")
	}
	q := *p
	q.spec.State = slices.Clone(p.spec.State)
	q.layout = nil
	q.mapSize = 0
	for i, f := range q.spec.State {
		f, err := resolve(f, a[f.Name])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		q.spec.State[i] = f
		key := []byte(*asm([]byte(f.Name)))
		if f.Type == "varbytes" {
			q.variableAt = q.mapSize + len(key)
		}
		prefix := append(key, mustScriptValue(script.PushDataPrefix(a[f.Name]))...)
		q.mapSize += len(prefix)
		q.layout = append(q.layout, mapField{prefix: prefix, offset: q.mapSize})
		q.mapSize += f.Length
	}
	if q.spec.CarrierField != "" && (q.carrier != 0 || q.amount(a) == 0 || q.amount(a) > maxCarrier) {
		return nil, errors.New("invalid variable carrier")
	}
	return &q, nil
}
func (p *Program) DescribeAsset(a Asset) (string, error) {
	q, e := p.bind(a)
	if e != nil {
		return "", e
	}
	return q.Describe(), nil
}

// Read verifies the full template against this manifest. Authenticating the
// issuer, certificate and issuance history belongs to the asset protocol.
func (p *Program) Read(o *tx.TransactionOutput) (Asset, error) {
	invalid := errors.New("not a canonical UCA output")
	if o == nil || o.LockingScript == nil {
		return Asset{}, invalid
	}
	c, e := script.DecodeScript(*o.LockingScript, script.DecodeOptionsParseOpReturn)
	// Count pushes from the end so binary values may contain opcode bytes.
	// Rebuilding below also checks the immutable keys, order and push encodings.
	start := len(c) - 2*len(p.spec.State)
	if e != nil || start < 3 || c[start-3].Op != script.OpRETURN {
		return nil, invalid
	}
	a := Asset{}
	for i, f := range p.spec.State {
		a[f.Name] = bytes.Clone(c[start+2*i+1].Data)
	}
	l, e := p.Lock(a)
	if e != nil || o.Satoshis != p.amount(a) || !bytes.Equal(*l, *o.LockingScript) {
		return Asset{}, invalid
	}
	return a, nil
}

func (p *Program) arguments(id int, args [][]byte) ([]byte, error) {
	if (p.cosigner != nil && id != p.terminalID) || id < 0 || id >= len(p.methods) || len(args) != len(p.methods[id].args) {
		return nil, errors.New("unknown method or wrong arity")
	}
	for i, f := range p.methods[id].args {
		if _, err := resolve(f, args[i]); err != nil {
			return nil, fmt.Errorf("argument %d: %w", i, err)
		}
	}
	return bytes.Join(args, nil), nil
}

// Witness pushes must use minimal opcodes. MAP values always have explicit lengths.
func pushValue(v []byte) *script.Script {
	if len(v) == 1 {
		if v[0] >= 1 && v[0] <= 16 {
			return asm(int(v[0]))
		}
		if v[0] == 129 {
			return asm("OP_1NEGATE")
		}
	}
	return asm(v)
}

// Build executes the actual embedded handler against state and arguments.
// A final OP_TRUE permits zero authorization. Capture the stack just before it.
func (p *Program) Build(a Asset, id int, args ...[]byte) (Result, error) {
	var r Result
	p, e := p.bind(a)
	if e != nil {
		return r, e
	}
	if _, e := p.arguments(id, args); e != nil {
		return r, e
	}
	in := new(script.Script)
	h := p.methods[id]
	for _, idx := range h.fields {
		in = asm(in, pushValue(a[p.spec.State[idx].Name]))
	}
	for _, v := range args {
		in = asm(in, pushValue(v))
	}
	var stack [][]byte
	dbg := debug.NewDebugger()
	dbg.AttachBeforeExecuteOpcode(func(s *interpreter.State) { stack = s.DataStack })
	e = interpreter.NewEngine().Execute(interpreter.WithScripts(asm(h.code, "OP_TRUE"), in), interpreter.WithAfterChronicle(), interpreter.WithDebugger(dbg), interpreter.WithMaxStackMemory(1<<20))
	if e != nil {
		return r, e
	}
	n := len(h.fields)
	if len(stack) != n+2 {
		return r, errors.New("invalid result stack")
	}
	next := Asset{}
	for k, v := range a {
		next[k] = bytes.Clone(v)
	}
	for i, idx := range h.fields {
		f := p.spec.State[idx]
		if _, err := resolve(f, stack[i]); err != nil || (f.Type != "varbytes" && len(stack[i]) != f.Length) {
			return r, fmt.Errorf("invalid result field %s", f.Name)
		}
		next[f.Name] = bytes.Clone(stack[i])
	}
	if h.Terminal {
		auth := stack[n+1]
		if len(stack[n]) != 0 || len(auth) != 1 || (auth[0] != 1 && (auth[0] != 2 || p.issuer < 0 || h.Signer != "")) {
			return r, errors.New("invalid terminal result")
		}
		r.Authorization = auth[0]
		r.Outputs = []*tx.TransactionOutput{p.terminalOutput()}
		if p.spec.CarrierField != "" {
			name := h.Signer
			if name == "" {
				name = p.spec.State[p.owner].Name
			}
			if r.Authorization == 2 {
				name = "issuer"
			}
			r.Payment = p.amount(a)
			if e := r.appendPayment(a[name]); e != nil {
				return Result{}, e
			}
		}
		return r, nil
	}
	r.Next = next
	lock, e := p.Lock(r.Next)
	if e != nil {
		return Result{}, e
	}
	r.Outputs = []*tx.TransactionOutput{{Satoshis: p.amount(next), LockingScript: lock}}
	if v := stack[n]; len(v) != 0 {
		if len(v) != 8 || binary.LittleEndian.Uint64(v) >= 1<<53 {
			return Result{}, errors.New("invalid payment")
		}
		r.Payment = binary.LittleEndian.Uint64(v)
		if r.Payment > 0 {
			name := h.Payee
			if name == "" {
				name = p.spec.State[p.owner].Name
			}
			if e := r.appendPayment(a[name]); e != nil {
				return Result{}, e
			}
		}
	}
	if v := stack[n+1]; len(v) > 0 {
		if len(v) != 1 || v[0] != 1 {
			return Result{}, errors.New("invalid authorization")
		}
		r.Authorization = v[0]
	}
	return r, nil
}

func (r *Result) appendPayment(publicKey []byte) error {
	key, e := ec.ParsePubKey(publicKey)
	if e != nil {
		return e
	}
	addr, e := script.NewAddressFromPublicKey(key, false)
	if e != nil {
		return e
	}
	pay, e := p2pkh.Lock(addr)
	if e != nil {
		return e
	}
	r.Outputs = append(r.Outputs, &tx.TransactionOutput{Satoshis: r.Payment, LockingScript: pay})
	return nil
}

// Unlock accepts signatures over the final transaction. It checks the full
// locking script, including the independently reconstructed successor.
func (p *Program) Unlock(t *tx.Transaction, id int, args [][]byte, ownerSig []byte) error {
	return p.unlock(t, id, args, ownerSig, nil)
}

func (p *Program) UnlockCosignedBurn(t *tx.Transaction, args [][]byte, actorSig, secondSig []byte) error {
	if p.cosigner == nil || len(secondSig) == 0 {
		return errors.New("missing cosigner or signature")
	}
	return p.unlock(t, p.terminalID, args, actorSig, secondSig)
}

// UnlockJoint attaches the independent signature declared by a method.
func (p *Program) UnlockJoint(t *tx.Transaction, id int, args [][]byte, sig, second []byte) error {
	if id < 0 || id >= len(p.methods) || p.methods[id].Cosigner == "" {
		return errors.New("method has no cosigner")
	}
	return p.unlock(t, id, args, sig, second)
}
func (p *Program) unlock(t *tx.Transaction, id int, args [][]byte, ownerSig, secondSig []byte) error {
	if t == nil || len(t.Inputs) == 0 {
		return errors.New("missing asset input")
	}
	a, e := p.Read(t.Inputs[0].SourceTxOutput())
	if e != nil {
		return e
	}
	r, e := p.Build(a, id, args...)
	if e != nil {
		return e
	}
	if (len(ownerSig) == 0) != (r.Authorization == 0) {
		return errors.New("wrong owner signature slot")
	}
	if len(t.Outputs) < len(r.Outputs) {
		return errors.New("missing required output")
	}
	var prev, tail []byte
	for _, in := range t.Inputs {
		prev = append(prev, in.Bytes(true)[:36]...)
	}
	start := len(r.Outputs)
	if p.spec.CarrierField != "" && p.methods[id].Terminal {
		start = 1
	}
	for _, o := range t.Outputs[start:] {
		tail = append(tail, o.Bytes()...)
	}
	pre, e := t.CalcInputPreimage(0, sighash.AllForkID)
	if e != nil {
		return e
	}
	t.Inputs[0].UnlockingScript = asm(tail, ownerSig, pushValue(bytes.Join(args, nil)), id, prev, pre)
	if p.cosigner != nil || p.methods[id].Cosigner != "" {
		if len(secondSig) == 0 {
			return errors.New("missing cosignature")
		}
		if err := t.Inputs[0].UnlockingScript.AppendPushData(secondSig); err != nil {
			return err
		}
	}
	return VerifyInput(t, 0)
}

func VerifyInput(t *tx.Transaction, i int) error {
	if t == nil || i < 0 || i >= len(t.Inputs) || t.Inputs[i].SourceTxOutput() == nil {
		return errors.New("missing source output")
	}
	flags := f.Bip16 | f.VerifyCleanStack | f.VerifyStrictEncoding | f.VerifyLowS | f.VerifySigPushOnly | f.VerifyMinimalData | f.VerifyMinimalIf | f.VerifyNullFail | f.VerifyDERSignatures
	return interpreter.NewEngine().Execute(interpreter.WithTx(t, i, t.Inputs[i].SourceTxOutput()), interpreter.WithFlags(flags), interpreter.WithAfterChronicle())
}
