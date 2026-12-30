package merkle

import (
	"fmt"
	"slices"

	"github.com/bsv-blockchain/go-sdk/script"
)

// Each branch operates on its declared arguments. The common epilogue packs
// two records, one counter, a P2PKH payment and an optional signature request.
func (p *Program) branch(m method, code script.Script) (script.Script, error) {
	b := builder{height: 7}
	const (
		w slot = iota
		data
		count
		a
		d
		first
		second
	)
	if m.First == "append" {
		b.require(and(eq(a, count), eq(first, p.empty)))
	} else {
		b.require(and(gt(count, a), unary(eq(first, p.empty), "OP_NOT")))
	}
	for _, f := range p.spec.Arguments {
		v := cut(w, f.offset, f.width)
		if !slices.Contains(m.Inputs, f.Name) {
			b.require(eq(v, make([]byte, f.width)))
		} else if f.Type == "publicKey" {
			b.require(unary(eq(v, make([]byte, 33)), "OP_NOT"))
		}
	}
	if m.Second == "existing" {
		b.require(and(gt(count, d), unary(eq(second, p.empty), "OP_NOT")))
	} else {
		b.require(eq(second, p.empty))
	}
	for _, name := range m.Inputs {
		f, ok := p.fields[name]
		if !ok {
			return nil, fmt.Errorf("unknown input %s", name)
		}
		src := w
		if f.fromMap {
			src = data
		}
		if f.Type == "uint64" || f.Type == "uint8" || f.Type == "bool" {
			b.bind(number(src, f.offset, f.width))
		} else {
			b.bind(cut(src, f.offset, f.width))
		}
	}
	b.code = append(b.code, code...)
	results := make([]any, 2*len(p.spec.Tree.Leaf)+4)
	for i := range results {
		results[i] = slot(b.height + i)
	}
	b.height += len(results)
	mode := map[string]int{"": 0, "existing": 1, "allocate": 2}[m.Second]
	b.keep(7, append(results, mode)...)
	return b.code, nil
}

// Compile the same prefix and suffix for local execution and the combined
// dispatcher. Only method-specific operations are duplicated in the lock.
func (p *Program) rules(selector int) script.Script {
	b := builder{height: 2}
	w, data := slot(0), slot(1)
	count := b.bind(number(data, p.count, 8))
	a, d := b.bind(number(w, 1, 4)), b.bind(number(w, 5, 4))
	b.bind(cut(w, p.first, len(p.empty)))
	b.bind(cut(w, p.second, len(p.empty)))
	start := slot(b.height)
	if selector < 0 {
		p.dispatch(&b)
	} else {
		b.code = append(b.code, p.handlers[selector]...)
	}
	end := start + slot(2*len(p.spec.Tree.Leaf))
	mode := end + 4
	b.height = int(mode) + 1
	pack := func(i slot) slot {
		var rec any = 0
		for _, f := range p.spec.Tree.Leaf {
			if f.Type == "uint64" {
				rec = cat(rec, u64(i))
			} else {
				b.require(or(eq(i, 0), eq(unary(i, "OP_SIZE OP_NIP"), 33)))
				rec = cat(rec, choose(eq(i, 0), make([]byte, 33), i))
			}
			i++
		}
		return b.bind(rec)
	}
	nextA := pack(start)
	nextB := pack(start + slot(len(p.spec.Tree.Leaf)))
	two := b.bind(unary(eq(nextB, p.empty), "OP_NOT"))
	b.require(choose(eq(mode, 2), unary(gt(d, count), "OP_NOT"), eq(mode, two)))
	size := b.bind(add(count, or(eq(count, a), and(two, eq(count, d)))))
	b.require(gt((1<<p.depth)+1, size))
	amount, payee, signer := end+1, end+2, end+3
	b.require(choose(eq(amount, 0), eq(payee, 0), eq(unary(payee, "OP_SIZE OP_NIP"), 33)))
	payment := choose(eq(amount, 0), 0, binaryOp(u64(amount), payee, p.payment))
	b.keep(0, w, data, nextA, nextB, two, u64(end), size, payment, signer)
	return b.code
}

func (p *Program) dispatch(b *builder) {
	for i, h := range p.handlers {
		b.push(eq(number(slot(0), 0, 1), i), b.height)
		if i == len(p.handlers)-1 {
			b.op("OP_VERIFY")
		} else {
			b.op("OP_IF")
		}
		b.code = append(b.code, h...)
		if i < len(p.handlers)-1 {
			b.op("OP_ELSE")
		}
	}
	for i := 1; i < len(p.handlers); i++ {
		b.op("OP_ENDIF")
	}
}
