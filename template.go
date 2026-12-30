package uca

import (
	"fmt"
	"slices"

	"github.com/bsv-blockchain/go-sdk/script"
)

const mapAddress = "1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5"

type mapField struct {
	prefix []byte // encoded name push and value push length
	offset int    // value offset relative to the first MAP key push
}

func pick(depth int) *script.Script { return asm(depth, "OP_PICK") }
func slice(depth, start, n int) *script.Script {
	return asm(pick(depth), start, "OP_SPLIT OP_NIP", n, "OP_SPLIT OP_DROP")
}
func width(fs []Field) int {
	n := 0
	for _, f := range fs {
		n += f.Length
	}
	return n
}
func size(depth, n int) *script.Script {
	return asm(pick(depth), "OP_SIZE", n, "OP_NUMEQUALVERIFY OP_DROP")
}
func checkField(depth int, f Field) *script.Script {
	s := size(depth, f.Length)
	switch f.Type {
	case "publicKey":
		return asm(s, slice(depth, 0, 1), "OP_DUP OP_2 OP_EQUAL OP_SWAP OP_3 OP_EQUAL OP_BOOLOR OP_VERIFY")
	case "uint64":
		return asm(s, pick(depth), "OP_DUP OP_BIN2NUM OP_DUP OP_8 OP_NUM2BIN OP_ROT OP_EQUALVERIFY OP_0", int64(1)<<53, "OP_WITHIN OP_VERIFY")
	}
	return s
}

// Share extraction and writeback for handlers with identical ordered inputs.
// Groups and selectors follow numeric method order for deterministic bytecode.
func (p *Program) dispatch() *script.Script {
	var groups [][]int
	for id, h := range p.methods {
		index := slices.IndexFunc(groups, func(ids []int) bool {
			other := p.methods[ids[0]]
			return slices.Equal(h.fields, other.fields) && slices.Equal(h.Arguments, other.Arguments)
		})
		if index < 0 {
			groups = append(groups, []int{id})
		} else {
			groups[index] = append(groups[index], id)
		}
	}
	var branches *script.Script
	for _, ids := range groups {
		branch := p.branch(ids)
		if branches == nil {
			branches = branch
			continue
		}
		match := asm(pick(3), ids[0], "OP_NUMEQUAL")
		for _, id := range ids[1:] {
			match = asm(match, pick(4), id, "OP_NUMEQUAL OP_BOOLOR")
		}
		branches = asm(match, "OP_IF", branch, "OP_ELSE", branches, "OP_ENDIF")
	}
	return branches
}

func (p *Program) branch(ids []int) *script.Script {
	h := p.methods[ids[0]]
	b := asm(size(4, width(h.args)))
	for j, idx := range h.fields {
		b = asm(b, slice(j, p.layout[idx].offset, p.spec.State[idx].Length))
	}
	for j, f := range h.args {
		b = asm(b, slice(4+len(h.fields)+j, width(h.args[:j]), f.Length), checkField(0, f))
	}
	// Check the selector even in the fallback group.
	depth := 3 + len(h.fields) + len(h.args)
	run := asm(pick(depth), ids[0], "OP_NUMEQUALVERIFY", h.code)
	for _, id := range ids[1:] {
		run = asm(pick(depth), id, "OP_NUMEQUAL OP_IF", p.methods[id].code, "OP_ELSE", run, "OP_ENDIF")
	}
	return asm(b, run, p.merge(h))
}

// merge normalizes every branch to [nextMAP payment authorization].
// Keep the original MAP on the framework stack for authorization and payout.
// Each fixed-width replacement preserves offsets even for reordered field lists.
func (p *Program) merge(h method) *script.Script {
	b := asm("OP_TOALTSTACK OP_TOALTSTACK", pick(len(h.fields)))
	for j := len(h.fields) - 1; j >= 0; j-- {
		idx := h.fields[j]
		f, start := p.spec.State[idx], p.layout[idx].offset
		// ... replacement map -> ... replacement prefix remainder
		b = asm(b, checkField(1, f), start, "OP_SPLIT")
		if start+f.Length == p.mapSize {
			b = asm(b, "OP_DROP OP_SWAP OP_CAT")
		} else {
			b = asm(b, f.Length, "OP_SPLIT OP_NIP OP_ROT OP_SWAP OP_CAT OP_CAT")
		}
	}
	return asm(b, "OP_FROMALTSTACK OP_FROMALTSTACK")
}

// Stack after extraction: tail ownerSig args id prevouts preimage MAP.
func (p *Program) template() *script.Script {
	owner := p.layout[p.owner].offset
	prefix := asm("OP_DEPTH", 6, "OP_NUMEQUALVERIFY", pick(5), "OP_SIZE", 68, "OP_LESSTHANOREQUAL OP_VERIFY OP_DROP",
		preimageCheck(), "OP_DUP OP_SIZE", 52+p.mapSize, "OP_SUB OP_SPLIT OP_NIP", p.mapSize, "OP_SPLIT OP_DROP",
		pick(2), "OP_HASH256", slice(2, 4, 32), "OP_EQUALVERIFY",
		slice(2, 0, 36), slice(2, 68, 36), "OP_EQUALVERIFY",
		pick(1), "OP_SIZE", 40, "OP_SUB OP_SPLIT OP_NIP", 32, "OP_SPLIT OP_DROP OP_TOALTSTACK")
	// Match exact boolean encodings, including when minimal-if policy is absent.
	auth := asm("OP_DUP OP_1 OP_EQUAL OP_IF OP_DROP", pick(7), "OP_SIZE OP_1SUB OP_SPLIT 41 OP_EQUALVERIFY 41 OP_CAT", slice(3, owner, 33), "OP_CHECKSIGVERIFY OP_ELSE OP_0 OP_EQUALVERIFY", pick(7), "OP_0 OP_EQUALVERIFY OP_ENDIF")
	// Payment is empty or an eight-byte amount to the previous owner.
	payout := asm("OP_DUP OP_BIN2NUM OP_0 OP_NUMNOTEQUAL OP_IF", checkField(0, Field{Type: "uint64", Length: 8}),
		"1976a914 OP_CAT", slice(2, owner, 33), "OP_HASH160 OP_CAT 88ac OP_CAT OP_ELSE OP_DROP OP_0 OP_ENDIF OP_TOALTSTACK")
	// Retain CompactSize, code, OP_RETURN and the MAP address and SET.
	suffix := asm(pick(2), 104, "OP_SPLIT OP_NIP OP_SIZE", 52+p.mapSize,
		"OP_SUB OP_SPLIT OP_DROP OP_SWAP OP_CAT",
		[]byte{1, 0, 0, 0, 0, 0, 0, 0}, "OP_SWAP OP_CAT OP_FROMALTSTACK OP_CAT", pick(7),
		"OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE")
	return asm(prefix, p.dispatch(), auth, payout, suffix)
}

func (p *Program) Lock(a Asset) (*script.Script, error) {
	p, err := p.bind(a)
	if err != nil {
		return nil, err
	}
	lock := asm(p.template(), "OP_RETURN", []byte(mapAddress), []byte("SET"))
	for i, f := range p.spec.State {
		*lock = append(*lock, p.layout[i].prefix...)
		*lock = append(*lock, a[f.Name]...)
	}
	if len(*lock) < 253 || len(*lock) > 65535 {
		return nil, fmt.Errorf("script size unsupported")
	}
	return lock, nil
}
