package uca

import (
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/bsv-blockchain/go-sdk/script"
	tx "github.com/bsv-blockchain/go-sdk/transaction"
)

const maxVariableBytes = 32768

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
func rest(depth, start int) *script.Script {
	return asm(pick(depth), start, "OP_SPLIT OP_NIP")
}

func checkVariable(depth int) *script.Script {
	return asm(pick(depth), "OP_SIZE OP_1", maxVariableBytes+1, "OP_WITHIN OP_VERIFY OP_DROP")
}

// Encode the final value as a length-prefixed MAP push.
func variablePush() *script.Script {
	return asm("OP_SIZE OP_DUP", 76, "OP_LESSTHAN OP_IF OP_2 OP_NUM2BIN OP_1 OP_SPLIT OP_DROP OP_ELSE",
		"OP_DUP", 256, "OP_LESSTHAN OP_IF OP_2 OP_NUM2BIN OP_1 OP_SPLIT OP_DROP 4c OP_SWAP OP_CAT OP_ELSE",
		"OP_3 OP_NUM2BIN OP_2 OP_SPLIT OP_DROP 4d OP_SWAP OP_CAT OP_ENDIF OP_ENDIF OP_SWAP OP_CAT")
}

func checkField(depth int, f Field) *script.Script {
	if f.Type == "varbytes" {
		return checkVariable(depth)
	}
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
	b := new(script.Script)
	if len(h.args) == 0 || h.args[len(h.args)-1].Type != "varbytes" {
		b = asm(size(4, width(h.args)))
	}
	for j, idx := range h.fields {
		if p.spec.State[idx].Type == "varbytes" {
			b = asm(b, rest(j, p.variableAt), "OP_1 OP_SPLIT OP_SWAP OP_BIN2NUM OP_DUP", 76,
				"OP_LESSTHAN OP_IF OP_DROP OP_ELSE", 76, "OP_NUMEQUAL OP_IF OP_1 OP_ELSE OP_2 OP_ENDIF OP_SPLIT OP_NIP OP_ENDIF")
		} else {
			b = asm(b, slice(j, p.layout[idx].offset, p.spec.State[idx].Length))
		}
	}
	for j, f := range h.args {
		arg := slice(4+len(h.fields)+j, width(h.args[:j]), f.Length)
		if f.Type == "varbytes" {
			arg = rest(4+len(h.fields)+j, width(h.args[:j]))
		}
		b = asm(b, arg, checkField(0, f))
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
		if f.Type == "varbytes" {
			b = asm(b, checkVariable(1), p.variableAt, "OP_SPLIT OP_DROP OP_SWAP", variablePush(), "OP_CAT")
			continue
		}
		// ... replacement map -> ... replacement prefix remainder
		b = asm(b, checkField(1, f), start, "OP_SPLIT")
		if !p.variable && start+f.Length == p.mapSize {
			b = asm(b, "OP_DROP OP_SWAP OP_CAT")
		} else {
			b = asm(b, f.Length, "OP_SPLIT OP_NIP OP_ROT OP_SWAP OP_CAT OP_CAT")
		}
	}
	return asm(b, "OP_FROMALTSTACK OP_FROMALTSTACK")
}

// Stack after extraction: tail ownerSig args id prevouts preimage MAP.
// Reserve three bytes so the encoded offset cannot change the template size.
func mapPosition(n int) *script.Script {
	return asm([]byte{byte(n), byte(n >> 8), byte(n >> 16)}, "OP_BIN2NUM")
}

func (p *Program) template(mapAt int) *script.Script {
	// Select keys from the spent state, before any field replacement.
	key := func(depth int, name string) *script.Script {
		idx := p.owner
		if name != "" {
			idx = slices.IndexFunc(p.spec.State, func(f Field) bool { return f.Name == name })
		}
		return slice(depth, p.layout[idx].offset, 33)
	}
	choose := func(depth int, pay bool) *script.Script {
		out := key(depth, "")
		for id, m := range p.methods {
			name := m.Signer
			if pay {
				name = m.Payee
			}
			if !m.Terminal && name != "" {
				out = asm(pick(depth+3), id, "OP_NUMEQUAL OP_IF", key(depth, name), "OP_ELSE", out, "OP_ENDIF")
			}
		}
		return out
	}
	extract := asm("OP_DUP OP_SIZE", 52+p.mapSize, "OP_SUB OP_SPLIT OP_NIP", p.mapSize, "OP_SPLIT OP_DROP")
	if p.variable {
		extract = asm("OP_DUP", mapPosition(107+mapAt), "OP_SPLIT OP_NIP OP_SIZE", 52, "OP_SUB OP_SPLIT OP_DROP")
	}
	prefix := asm("OP_DEPTH", 6, "OP_NUMEQUALVERIFY", pick(5), "OP_SIZE", 68, "OP_LESSTHANOREQUAL OP_VERIFY OP_DROP",
		preimageCheck(), extract,
		pick(2), "OP_HASH256", slice(2, 4, 32), "OP_EQUALVERIFY",
		slice(2, 0, 36), slice(2, 68, 36), "OP_EQUALVERIFY",
		pick(1), "OP_SIZE", 40, "OP_SUB OP_SPLIT OP_NIP", 32, "OP_SPLIT OP_DROP OP_TOALTSTACK")
	// Match exact boolean encodings, including when minimal-if policy is absent.
	auth := asm("OP_DUP OP_1 OP_EQUAL OP_IF OP_DROP", pick(7), "OP_SIZE OP_1SUB OP_SPLIT 41 OP_EQUALVERIFY 41 OP_CAT", choose(3, false), "OP_CHECKSIGVERIFY OP_ELSE OP_0 OP_EQUALVERIFY", pick(7), "OP_0 OP_EQUALVERIFY OP_ENDIF")
	// Payment is empty or an eight-byte amount to the selected previous key.
	payout := asm("OP_DUP OP_BIN2NUM OP_0 OP_NUMNOTEQUAL OP_IF", checkField(0, Field{Type: "uint64", Length: 8}),
		"1976a914 OP_CAT", choose(2, true), "OP_HASH160 OP_CAT 88ac OP_CAT OP_ELSE OP_DROP OP_0 OP_ENDIF OP_TOALTSTACK")
	// Retain CompactSize, code, OP_RETURN and the MAP address and SET.
	suffix := asm(pick(2), 104, "OP_SPLIT OP_NIP OP_SIZE", 52+p.mapSize,
		"OP_SUB OP_SPLIT OP_DROP OP_SWAP OP_CAT",
		binary.LittleEndian.AppendUint64(nil, p.value()), "OP_SWAP OP_CAT OP_FROMALTSTACK OP_CAT", pick(7),
		"OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE")
	if p.variable {
		// A three-byte CompactSize precedes scriptCode. Rebuild it for the successor.
		amount := asm(binary.LittleEndian.AppendUint64(nil, p.value()))
		if p.spec.CarrierField != "" {
			amount = asm(slice(0, p.layout[p.balanceIndex].offset, 8), "OP_DUP OP_BIN2NUM OP_1", int64(maxCarrier+1), "OP_WITHIN OP_VERIFY")
		}
		suffix = asm(amount, rest(3, 107), mapPosition(mapAt), "OP_SPLIT OP_DROP OP_ROT OP_CAT OP_SIZE OP_DUP", 65536,
			"OP_LESSTHAN OP_VERIFY OP_3 OP_NUM2BIN OP_2 OP_SPLIT OP_DROP fd OP_SWAP OP_CAT OP_SWAP OP_CAT OP_CAT",
			"OP_FROMALTSTACK OP_CAT", pick(7),
			"OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE")
	}
	if p.spec.CarrierField != "" {
		// The signed preimage ends in value (8), sequence (4), hashOutputs (32), locktime and sighash (8).
		offset := p.layout[p.balanceIndex].offset
		prefix = asm(prefix, pick(1), "OP_SIZE", 52, "OP_SUB OP_SPLIT OP_NIP OP_8 OP_SPLIT OP_DROP", slice(1, offset, 8), "OP_EQUALVERIFY")
	}
	if p.spec.CarrierField != "" && !p.variable {
		offset := p.layout[p.balanceIndex].offset
		// Keep the successor amount below its script while reconstructing output zero.
		suffix = asm(slice(0, offset, 8), "OP_DUP OP_BIN2NUM OP_1", int64(maxCarrier+1), "OP_WITHIN OP_VERIFY OP_SWAP",
			pick(3), 104, "OP_SPLIT OP_NIP OP_SIZE", 52+p.mapSize, "OP_SUB OP_SPLIT OP_DROP OP_SWAP OP_CAT OP_CAT OP_FROMALTSTACK OP_CAT", pick(7),
			"OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE")
	}
	// Only explicitly terminal selectors can consume without a successor.
	// The original stack is tail sig args id prevouts preimage MAP next payment auth.
	end := asm(auth, payout, suffix)
	for id, h := range p.methods {
		if !h.Terminal {
			continue
		}
		role := asm("OP_1 OP_EQUALVERIFY", key(2, h.Signer))
		if p.issuer >= 0 && h.Signer == "" {
			role = asm("OP_DUP OP_2 OP_EQUAL OP_IF OP_DROP", slice(2, p.layout[p.issuer].offset, 33),
				"OP_ELSE OP_1 OP_EQUALVERIFY", key(2, ""), "OP_ENDIF")
		}
		if p.cosigner != nil {
			// Stack ends in payment, role key. The 34-byte tail must contain
			// exactly a positive P2PKH payment to that key, capped by the input.
			role = asm(role, "OP_DUP OP_HASH160 1976a914 OP_SWAP OP_CAT 88ac OP_CAT",
				pick(10), "OP_8 OP_SPLIT OP_ROT OP_EQUALVERIFY OP_BIN2NUM",
				"OP_1", int64(p.value()+1), "OP_WITHIN OP_VERIFY")
		}
		if p.spec.CarrierField != "" {
			// Require output 1 to return the entire remaining balance to the signing role.
			role = asm(role, "OP_DUP OP_HASH160 1976a914 OP_SWAP OP_CAT 88ac OP_CAT", slice(4, p.layout[p.balanceIndex].offset, 8), "OP_SWAP OP_CAT", slice(10, 0, 34), "OP_EQUALVERIFY")
		}
		terminal := asm(role, pick(8), "OP_SIZE OP_1SUB OP_SPLIT 41 OP_EQUALVERIFY 41 OP_CAT OP_SWAP OP_CHECKSIGVERIFY",
			"OP_0 OP_EQUALVERIFY OP_DROP", p.terminalOutput().Bytes(), pick(7),
			"OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE")
		end = asm(pick(6), id, "OP_NUMEQUAL OP_IF", terminal, "OP_ELSE", end, "OP_ENDIF")
	}
	if p.carrier != 0 {
		prefix = asm("OP_1 OP_DROP", prefix)
	}
	if p.cosigner != nil {
		// Extra top item is the independent signature. Bind the only allowed
		// method, a single prevout and the exact payout length before dispatch.
		prefix = asm("OP_SIZE OP_1SUB OP_SPLIT 41 OP_EQUALVERIFY 41 OP_CAT", p.cosigner,
			"OP_CHECKSIGVERIFY", pick(2), p.terminalID, "OP_NUMEQUALVERIFY",
			size(1, 36), size(5, 34), prefix)
	}
	// A seventh witness item is mandatory exactly for joint selectors.
	// Save it below hashOutputs while the ordinary prefix verifies the preimage.
	if slices.ContainsFunc(p.methods, func(m method) bool { return m.Cosigner != "" }) {

		prefix = asm("OP_DEPTH OP_7 OP_NUMEQUAL OP_IF OP_TOALTSTACK OP_ELSE OP_0 OP_TOALTSTACK OP_ENDIF", prefix,
			"OP_FROMALTSTACK OP_FROMALTSTACK OP_SWAP OP_TOALTSTACK")
		joint := asm("OP_0 OP_EQUALVERIFY")
		for id, m := range p.methods {
			if m.Cosigner == "" {
				continue
			}
			joint = asm(pick(4), id, "OP_NUMEQUAL OP_IF OP_SIZE OP_1SUB OP_SPLIT 41 OP_EQUALVERIFY 41 OP_CAT", key(1, m.Cosigner), "OP_CHECKSIGVERIFY OP_ELSE", joint, "OP_ENDIF")
		}
		prefix = asm(prefix, joint)
	}
	return asm(prefix, p.dispatch(), end)
}
func (p *Program) terminalOutput() *tx.TransactionOutput {
	lock := mustScriptValue(declaration(string(p.defaults["protocol"]), p.defaults["version"][0], "burn"))
	return &tx.TransactionOutput{LockingScript: lock}
}

func (p *Program) Lock(a Asset) (*script.Script, error) {
	p, err := p.bind(a)
	if err != nil {
		return nil, err
	}
	lock := asm(p.template(0), "OP_RETURN", []byte(mapAddress), []byte("SET"))
	if p.variable {
		lock = asm(p.template(len(*lock)), "OP_RETURN", []byte(mapAddress), []byte("SET"))
	}
	for i, f := range p.spec.State {
		*lock = append(*lock, p.layout[i].prefix...)
		*lock = append(*lock, a[f.Name]...)
	}
	if len(*lock) < 253 || len(*lock) > 65535 {
		return nil, fmt.Errorf("script size unsupported")
	}
	return lock, nil
}
