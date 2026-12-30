package merkle

import "github.com/bsv-blockchain/go-sdk/script"

// The trusted proof module consumes six operands and returns three values.
// The same module is used for both updates, including the intermediate root.
func (p *Program) fold(b *builder, root, count, index, old, next, path slot) (slot, slot, slot) {
	base := b.height
	for _, v := range []slot{root, count, index, old, next, path} {
		b.bind(v)
	}
	b.op(p.proof)
	b.height = base + 3
	return slot(base), slot(base + 1), slot(base + 2)
}

func (p *Program) checkRecipient(b *builder, w, path slot) {
	if p.key < 0 {
		return
	}
	key := cut(w, p.key, 33)
	b.push(unary(eq(key, make([]byte, 33)), "OP_NOT"), b.height)
	b.op("OP_IF")
	b.push(key, b.height)
	b.op("OP_SWAP", p.publicKey, "OP_ENDIF")
}

func (p *Program) handler() *script.Script {
	b := builder{code: p.rules(-1), height: 9}
	w, m := slot(0), slot(1)
	root := b.bind(cut(m, p.root, 32))
	count := b.bind(number(m, p.count, 8))
	path := b.bind(unary(w, p.header, "OP_SPLIT OP_NIP"))
	p.checkRecipient(&b, w, path)
	a := b.bind(number(w, 1, 4))
	d := b.bind(number(w, 5, 4))
	b.require(choose(slot(4), unary(eq(a, d), "OP_NOT"), eq(d, 0)))
	first := b.bind(cut(w, p.first, len(p.empty)))
	base := b.height
	r, n, rest := p.fold(&b, root, count, a, first, 2, path)
	b.push(slot(4), b.height)
	b.op("OP_IF")
	second := b.bind(cut(w, p.second, len(p.empty)))
	r2, n2, rest2 := p.fold(&b, r, n, d, second, 3, rest)
	b.keep(base, r2, n2, rest2)
	b.op("OP_ENDIF")
	b.require(eq(rest, 0))
	b.require(eq(n, slot(6)))
	// Preserve all immutable fields and exact MAP key pushes.
	out := cat(cut(m, 0, p.counter), slot(5))
	out = cat(out, cut(m, p.counter+8, p.root-p.counter-8))
	out = cat(cat(out, r), cut(m, p.root+32, p.count-p.root-32))
	b.keep(0, cat(out, u64(n)), slot(7), slot(8))
	return &b.code
}
