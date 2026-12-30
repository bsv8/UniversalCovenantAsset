package uca

import (
	"encoding/hex"
	"math/big"
	"strings"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	"github.com/bsv-blockchain/go-sdk/script"
	assembly "github.com/bsv8/BitcoinScriptFunctions"
)

func mustScriptValue[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
func checkBuild(err error) {
	if err != nil {
		panic(err)
	}
}
func asm(parts ...any) *script.Script {
	s := new(script.Script)
	for _, p := range parts {
		switch x := p.(type) {
		case string:
			*s = append(*s, *mustScriptValue(script.NewFromASM(strings.Join(strings.Fields(x), " ")))...)
		case []byte:
			checkBuild(s.AppendPushData(x))
		case int64:
			checkBuild(s.AppendBigInt(*big.NewInt(x)))
		case int:
			checkBuild(s.AppendBigInt(*big.NewInt(int64(x))))
		case *big.Int:
			checkBuild(s.AppendBigInt(*x))
		case *script.Script:
			*s = append(*s, *x...)
		default:
			panic("unknown script part")
		}
	}
	return s
}

// Implementation of sCrypt Tx.checkPreimage. These are public
// scrypt-ts 1.4.5 Tx constants, unrelated to any wallet or service keys.
// Preserve the minimal integer length across the endian conversion for DER.
func preimageCheck() *script.Script {
	num := func(h string) *big.Int { return new(big.Int).SetBytes(mustScriptValue(hex.DecodeString(h))) }
	r := "1008ce7480da41702918d1ec8e6849ba32b4d65b1e40dc669c31a1e6306b266c"
	d := num("26f00fe2340a84335ebdf30f57e9bb58487117b29355718f5e46bf5168d7df97")
	inv := num("c8ffdbaa05d93aa4ede79ec58f06a72562048b775a3507c2bf44bde4f007c40a")
	n := ec.S256().N
	reverse := mustScriptValue((assembly.Options{}).Assemble(nil, "std/signature/reverse32.bsf"))
	return asm("OP_DUP OP_HASH256", reverse, "00 OP_CAT OP_BIN2NUM",
		new(big.Int).Mul(num(r), d), "OP_ADD", inv, "OP_MUL", n, "OP_MOD OP_DUP",
		new(big.Int).Rsh(n, 1), "OP_GREATERTHAN OP_IF", n, "OP_SWAP OP_SUB OP_ENDIF",
		"OP_SIZE OP_TOALTSTACK", 32, "OP_NUM2BIN", reverse, 32, "OP_FROMALTSTACK OP_SUB OP_SPLIT OP_NIP",
		"OP_SIZE OP_SWAP OP_CAT", "0220"+r+"02 OP_SWAP OP_CAT OP_SIZE OP_SWAP OP_CAT 30 OP_SWAP OP_CAT 41 OP_CAT",
		"02ba79df5f8ae7604a9830f03c7933028186aede0675a16f025dc4f8be8eec0382 OP_CHECKSIGVERIFY")
}
