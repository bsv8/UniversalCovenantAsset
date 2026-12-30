package merkle

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	tx "github.com/bsv-blockchain/go-sdk/transaction"
	uca "github.com/bsv8/UniversalCovenantAsset"
)

func (p *Program) data(s State) []byte {
	b := bytes.Clone(p.layout)
	le.PutUint64(b[p.counter:], s.Counter)
	h := p.Root(s)
	copy(b[p.root:], h[:])
	le.PutUint64(b[p.count:], s.Count)
	return b
}

func (p *Program) Output(s State) (*tx.TransactionOutput, error) {
	if s.Count == 0 || s.Count > 1<<p.depth {
		return nil, errors.New("invalid registry count")
	}
	lock, e := p.registry.Lock(p.data(s))
	if e != nil {
		return nil, e
	}
	return &tx.TransactionOutput{Satoshis: 1, LockingScript: lock}, nil
}

type Call struct {
	Method         byte
	Source, Target uint32
	Arguments      map[string][]byte
	Allocation     *uint32
}

type Plan struct {
	Next            State
	Outputs         []*tx.TransactionOutput
	Witness, Signer []byte
}

func (p *Program) Build(s State, c Call) (Plan, error) {
	if s.Count == 0 || s.Count > 1<<p.depth {
		return Plan{}, errors.New("invalid registry count")
	}
	m, ok := p.spec.Methods[int(c.Method)]
	if !ok {
		return Plan{}, errors.New("unknown method")
	}
	if m.First == "append" {
		if c.Source != 0 || s.Count >= 1<<p.depth {
			return Plan{}, errors.New("cannot append")
		}
		c.Source = uint32(s.Count)
	}
	w := make([]byte, p.header)
	w[0] = c.Method
	le.PutUint32(w[1:], c.Source)
	if m.Second == "existing" {
		le.PutUint32(w[5:], c.Target)
		copy(w[p.second:], p.Leaf(s, c.Target))
	} else if c.Target != 0 {
		return Plan{}, errors.New("unexpected second position")
	}
	copy(w[p.first:], p.Leaf(s, c.Source))
	if len(c.Arguments) != len(p.spec.Arguments) {
		return Plan{}, errors.New("wrong argument count")
	}
	for _, arg := range p.spec.Arguments {
		v := c.Arguments[arg.Name]
		if len(v) != arg.width {
			return Plan{}, fmt.Errorf("invalid argument %s", arg.Name)
		}
		copy(w[arg.offset:], v)
	}
	return p.apply(s, w, c.Allocation, false)
}

func (p *Program) Replay(s State, witness []byte) (Plan, error) {
	if s.Count == 0 || s.Count > 1<<p.depth {
		return Plan{}, errors.New("invalid registry count")
	}
	if len(witness) < p.header || int(witness[0]) >= len(p.handlers) {
		return Plan{}, errors.New("invalid registry witness")
	}
	plan, e := p.apply(s, bytes.Clone(witness[:p.header]), nil, true)
	if e != nil {
		return Plan{}, e
	}
	if !bytes.Equal(plan.Witness, witness) {
		return Plan{}, errors.New("proof mismatch")
	}
	return plan, nil
}

func (p *Program) apply(s State, w []byte, allocation *uint32, replay bool) (Plan, error) {
	data := p.data(s)
	rules := p.rules(int(w[0]))
	vals, e := uca.Evaluate(&rules, w, data)
	if e != nil {
		return Plan{}, fmt.Errorf("registry ASM: %w", e)
	}
	two := len(vals[4]) != 0
	// Only the handler decides whether a second record is needed. The wallet
	// selects its vacant position afterwards; the full verifier checks both paths.
	if !replay && two && p.spec.Methods[int(w[0])].Second == "allocate" {
		if allocation != nil {
			le.PutUint32(w[5:], *allocation)
		} else if s.Count < 1<<p.depth {
			le.PutUint32(w[5:], uint32(s.Count))
		} else {
			return Plan{}, errors.New("tree full, choose a vacant position")
		}
	} else if allocation != nil {
		return Plan{}, errors.New("unexpected allocation")
	}
	a, d := le.Uint32(w[1:]), le.Uint32(w[5:])
	if two && uint64(d) > s.Count {
		return Plan{}, errors.New("position gap")
	}
	proof := bytes.Clone(w)
	if p.key >= 0 && w[p.key] != 0 {
		key, err := ec.ParsePubKey(w[p.key : p.key+33])
		if err != nil {
			return Plan{}, err
		}
		y := key.Y.FillBytes(make([]byte, 32))
		slices.Reverse(y)
		proof = append(proof, y...)
	}
	next := s
	next.Counter = le.Uint64(vals[5])
	proof = append(proof, p.update(&next, a, vals[2])...)
	if two {
		proof = append(proof, p.update(&next, d, vals[3])...)
	}
	if e = p.registry.CheckResult(proof, data, p.data(next), vals[7], vals[8]); e != nil {
		return Plan{}, fmt.Errorf("registry proof: %w", e)
	}
	out, e := p.Output(next)
	if e != nil {
		return Plan{}, e
	}
	plan := Plan{Next: next, Outputs: []*tx.TransactionOutput{out}, Witness: proof, Signer: vals[8]}
	if len(vals[7]) > 0 {
		payment := new(tx.TransactionOutput)
		if _, e = payment.ReadFrom(bytes.NewReader(vals[7])); e != nil {
			return Plan{}, e
		}
		plan.Outputs = append(plan.Outputs, payment)
	}
	return plan, nil
}
