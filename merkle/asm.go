package merkle

import (
	"math/big"

	"github.com/bsv-blockchain/go-sdk/script"
)

// Code generation only. A slot is an absolute stack position within the
// handler. Expressions leave one value; branch arms have equal stack effects.
type slot int
type expression func(*builder, int)
type builder struct {
	code   script.Script
	height int
}

func (b *builder) op(parts ...any) {
	for _, v := range parts {
		var err error
		switch x := v.(type) {
		case int:
			err = b.code.AppendBigInt(*big.NewInt(int64(x)))
		case []byte:
			err = b.code.AppendPushData(x)
		case script.Script:
			b.code = append(b.code, x...)
		case string:
			var s *script.Script
			s, err = script.NewFromASM(x)
			if err == nil {
				b.code = append(b.code, (*s)...)
			}
		default:
			panic("unexpected instruction")
		}
		if err != nil {
			panic(err)
		}
	}
}

func (b *builder) push(v any, h int) {
	switch x := v.(type) {
	case slot:
		b.op(h-1-int(x), "OP_PICK")
	case expression:
		x(b, h)
	default:
		b.op(x)
	}
}

func (b *builder) bind(v any) slot { p := b.height; b.push(v, p); b.height++; return slot(p) }
func (b *builder) require(v any)   { b.push(v, b.height); b.op("OP_VERIFY") }
func (b *builder) keep(base int, vs ...any) {
	for i := len(vs) - 1; i >= 0; i-- {
		b.push(vs[i], b.height)
		b.op("OP_TOALTSTACK")
	}
	for i := 0; i < (b.height-base)/2; i++ {
		b.op("OP_2DROP")
	}
	if (b.height-base)%2 == 1 {
		b.op("OP_DROP")
	}
	for range vs {
		b.op("OP_FROMALTSTACK")
	}
	b.height = base + len(vs)
}

func unary(a any, ops ...any) expression {
	return func(b *builder, h int) { b.push(a, h); b.op(ops...) }
}

func binaryOp(a, c any, op any) expression {
	return func(b *builder, h int) { b.push(a, h); b.push(c, h+1); b.op(op) }
}

func choose(cond, a, c any) expression {
	return func(b *builder, h int) {
		b.push(cond, h)
		b.op("OP_IF")
		b.push(a, h)
		b.op("OP_ELSE")
		b.push(c, h)
		b.op("OP_ENDIF")
	}
}

func eq(a, c any) expression  { return binaryOp(a, c, "OP_EQUAL") }
func add(a, c any) expression { return binaryOp(a, c, "OP_ADD") }
func gt(a, c any) expression  { return binaryOp(a, c, "OP_GREATERTHAN") }
func and(a, c any) expression { return binaryOp(a, c, "OP_BOOLAND") }
func or(a, c any) expression  { return binaryOp(a, c, "OP_BOOLOR") }
func cat(a, c any) expression { return binaryOp(a, c, "OP_CAT") }
func cut(a any, off, n int) expression {
	return unary(a, off, "OP_SPLIT OP_NIP", n, "OP_SPLIT OP_DROP")
}

func number(a any, off, n int) expression { return unary(cut(a, off, n), "00 OP_CAT OP_BIN2NUM") }

// Script numbers use a sign bit. Add a ninth byte before removing the sign,
// rejecting overflow instead of truncating the high bits.
func u64(a any) expression { return unary(a, 9, "OP_NUM2BIN OP_8 OP_SPLIT 00 OP_EQUALVERIFY") }
