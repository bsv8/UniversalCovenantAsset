package uca

import (
	"embed"
	"errors"

	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/script/interpreter/debug"
	tx "github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	assembly "github.com/bsv8/BitcoinScriptFunctions"
)

//go:embed templates/authorize.bsf
var registryScripts embed.FS

// Registry hosts a trusted subprotocol script without a global owner.
// The handler consumes witness and MAP, returning successor MAP, serialized
// required payments and a signing public key (empty for public operations).
type Registry struct {
	Handler *script.Script
	MapSize int
}

// Evaluate runs the same script fragments used by the covenant to construct
// intermediate or final states. No signatures or chain access are needed.
func Evaluate(code *script.Script, inputs ...[]byte) ([][]byte, error) {
	in := new(script.Script)
	for _, v := range inputs {
		*in = append(*in, (*pushValue(v))...)
	}
	var stack [][]byte
	dbg := debug.NewDebugger()
	dbg.AttachBeforeExecuteOpcode(func(s *interpreter.State) { stack = s.DataStack })
	err := interpreter.NewEngine().Execute(interpreter.WithScripts(asm(code, "OP_TRUE"), in), interpreter.WithAfterChronicle(), interpreter.WithDebugger(dbg), interpreter.WithMaxStackMemory(8<<20))
	if err != nil {
		return nil, err
	}
	return stack, nil
}

func (r Registry) Lock(data []byte) (*script.Script, error) {
	if r.Handler == nil || r.MapSize <= 0 || len(data) != r.MapSize {
		return nil, errors.New("invalid registry layout")
	}
	// tail sig witness prevouts preimage. Bind input 0 and save hashOutputs.
	prefix := asm("OP_DEPTH OP_5 OP_NUMEQUALVERIFY", pick(4), "OP_SIZE", 68, "OP_LESSTHANOREQUAL OP_VERIFY OP_DROP", preimageCheck(),
		pick(1), "OP_HASH256", slice(1, 4, 32), "OP_EQUALVERIFY", slice(1, 0, 36), slice(1, 68, 36), "OP_EQUALVERIFY",
		"OP_DUP OP_SIZE", 40, "OP_SUB OP_SPLIT OP_NIP", 32, "OP_SPLIT OP_DROP OP_TOALTSTACK",
		pick(2), pick(1), "OP_SIZE", 52+r.MapSize, "OP_SUB OP_SPLIT OP_NIP", r.MapSize, "OP_SPLIT OP_DROP")
	// tail sig witness prevouts preimage nextMAP payments signer
	auth, err := (assembly.Options{}).Assemble(registryScripts, "templates/authorize.bsf")
	if err != nil {
		return nil, err
	}
	suffix := asm("OP_TOALTSTACK", size(0, r.MapSize), pick(1), 104, "OP_SPLIT OP_NIP OP_SIZE", 52+r.MapSize,
		"OP_SUB OP_SPLIT OP_DROP OP_SWAP OP_CAT", []byte{1, 0, 0, 0, 0, 0, 0, 0}, "OP_SWAP OP_CAT OP_FROMALTSTACK OP_CAT",
		pick(5), "OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_DROP OP_TRUE")
	lock := asm(prefix, r.Handler, auth, suffix, "OP_RETURN", []byte(mapAddress), []byte("SET"))
	*lock = append(*lock, data...)
	if len(*lock) < 253 || len(*lock) > 65535 {
		return nil, errors.New("unsupported registry script size")
	}
	return lock, nil
}

// RegistryUnlock builds the input stack for the final transaction. Call
// VerifyInput after attaching this script and before accepting a transition.
func RegistryUnlock(t *tx.Transaction, required int, witness, sig []byte) (*script.Script, error) {
	if t == nil || len(t.Inputs) == 0 || required < 1 || len(t.Outputs) < required || t.Inputs[0].SourceTxOutput() == nil {
		return nil, errors.New("missing registry input or outputs")
	}
	var prev, tail []byte
	for _, in := range t.Inputs {
		prev = append(prev, in.Bytes(true)[:36]...)
	}
	for _, out := range t.Outputs[required:] {
		tail = append(tail, out.Bytes()...)
	}
	pre, e := t.CalcInputPreimage(0, sighash.AllForkID)
	if e != nil {
		return nil, e
	}
	return asm(pushValue(tail), pushValue(sig), pushValue(witness), prev, pre), nil
}

// CheckResult verifies the constructed result without tracing every opcode
// of an unrolled membership proof.
func (r Registry) CheckResult(witness, data, next, payments, signer []byte) error {
	lock := asm(r.Handler, pushValue(signer), "OP_EQUALVERIFY", pushValue(payments), "OP_EQUALVERIFY", pushValue(next), "OP_EQUAL")
	return interpreter.NewEngine().Execute(interpreter.WithScripts(lock, asm(witness, data)), interpreter.WithAfterChronicle())
}
