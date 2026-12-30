import { parse } from "yaml";
import {
  Script,
  Spend,
  UnlockingScript,
  LockingScript,
  Transaction,
  TransactionSignature,
  PublicKey,
  Utils,
  Hash,
  type TransactionOutput,
} from "@bsv/sdk";
import { lock, text } from "./template.ts";

export type Asset = Record<string, number[]>;
export type Field = { name: string; type: string; length: number };
export type Method = { state: string[]; args: Field[]; code: number[] };

function requireValue(ok: unknown, why: string): asserts ok {
  if (!ok) throw Error(why);
}
function keys(o: unknown, allowed: string[]) {
  requireValue(
    o &&
      typeof o === "object" &&
      !Array.isArray(o) &&
      Object.keys(o).every((k) => allowed.includes(k)),
    "invalid declaration",
  );
}
function ident(s: string) {
  requireValue(
    typeof s === "string" && /^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(s),
    "invalid name",
  );
}
function field(name: string, type: string, length = 0): Field {
  if (
    type === "bytes" &&
    Number.isInteger(length) &&
    length >= 2 &&
    length <= 512
  )
    return { name, type, length };
  const widths = new Map([
    ["string", 0],
    ["uint8", 1],
    ["publicKey", 33],
    ["uint64", 8],
    ["bytes64", 64],
  ]);
  requireValue(length === 0 && widths.has(type), "invalid type or length");
  return { name, type, length: widths.get(type)! };
}
export function amount(n: number) {
  requireValue(Number.isSafeInteger(n) && n >= 0, "invalid uint64");
  return new Utils.Writer().writeUInt64LE(n).toArray();
}
export function value(v: number[]) {
  requireValue(v.length === 8 && v[7] === 0 && v[6] < 32, "invalid amount");
  return new Utils.Reader(v).readUInt64LEBn().toNumber();
}
function valid(f: Field, v: number[]) {
  requireValue(
    Array.isArray(v) &&
      v.every((x) => Number.isInteger(x) && x >= 0 && x <= 255),
    "missing or invalid " + f.name,
  );
  if (f.type === "string") {
    requireValue(v.length > 0 && v.length <= 255, "invalid string length");
    new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(v));
    return;
  }
  requireValue(v.length === f.length, "wrong width " + f.name);
  if (f.type === "publicKey") {
    const pk = PublicKey.fromString(Utils.toHex(v));
    requireValue(pk.validate() && pk.toString() === Utils.toHex(v), "bad key");
  }
  if (f.type === "uint64") value(v);
}
function initial(f: Field, s: string) {
  if (f.type === "string") return text(s);
  if (f.type === "uint8" || f.type === "uint64") {
    requireValue(/^\d+$/.test(s), "invalid integer");
    return f.type === "uint8" ? [Number(s)] : amount(Number(s));
  }
  requireValue(/^(?:[a-f0-9]{2})+$/i.test(s), "invalid hex");
  return Utils.toArray(s, "hex");
}

// The handler may never read below its declared local arguments or saved altstack.
function compile(source: string, depth: number, want: number) {
  const tokens = source
    .replace(/\/\/.*$/gm, "")
    .trim()
    .split(/\s+/);
  requireValue(tokens.length <= 256, "handler size");
  let alt = 0,
    last = -1;
  for (const op of tokens) {
    let need = 0,
      delta = 0,
      literal = -1;
    switch (op) {
      case "OP_DROP":
      case "OP_VERIFY":
        need = 1;
        delta = -1;
        break;
      case "OP_DUP":
        need = 1;
        delta = 1;
        break;
      case "OP_NIP":
      case "OP_CAT":
      case "OP_NUM2BIN":
      case "OP_GREATERTHAN":
      case "OP_ADD":
      case "OP_SUB":
      case "OP_EQUAL":
        need = 2;
        delta = -1;
        break;
      case "OP_SWAP":
      case "OP_SPLIT":
        need = 2;
        break;
      case "OP_ROT":
        need = 3;
        break;
      case "OP_BIN2NUM":
      case "OP_HASH256":
      case "OP_1ADD":
        need = 1;
        break;
      case "OP_TOALTSTACK":
        need = 1;
        delta = -1;
        alt++;
        break;
      case "OP_FROMALTSTACK":
        alt--;
        delta = 1;
        break;
      case "OP_PICK":
        requireValue(last >= 0, "dynamic PICK");
        need = last + 2;
        break;
      default:
        requireValue(/^OP_[0-9]$/.test(op), "unsupported opcode " + op);
        literal = Number(op[3]);
        delta = 1;
    }
    requireValue(depth >= need && alt >= 0, "stack underflow");
    depth += delta;
    last = literal;
  }
  requireValue(!alt && depth === want, "wrong result stack");
  return Script.fromASM(tokens.join(" ")).toBinary();
}

function sourceID(input: Transaction["inputs"][number]) {
  const id = input.sourceTXID ?? input.sourceTransaction?.id("hex");
  requireValue(id && /^[0-9a-f]{64}$/i.test(id), "missing outpoint");
  return id;
}
function context(tx: Transaction, prev: TransactionOutput, i = 0) {
  const input = tx.inputs[i];
  requireValue(input && prev.satoshis !== undefined, "missing source");
  return {
    sourceTXID: sourceID(input),
    sourceOutputIndex: input.sourceOutputIndex,
    sourceSatoshis: prev.satoshis,
    lockingScript: prev.lockingScript,
    transactionVersion: tx.version,
    otherInputs: tx.inputs.filter((_, j) => j !== i),
    outputs: tx.outputs,
    inputIndex: i,
    inputSequence: input.sequence ?? 0xffffffff,
    lockTime: tx.lockTime,
  };
}
export function preimage(tx: Transaction, prev: TransactionOutput, i = 0) {
  return TransactionSignature.format({
    ...context(tx, prev, i),
    subscript: prev.lockingScript,
    scope: 0x41,
  });
}
export function verifyInput(tx: Transaction, prev: TransactionOutput, i = 0) {
  const unlockingScript = tx.inputs[i]?.unlockingScript;
  requireValue(unlockingScript, "missing witness");
  return new Spend({ ...context(tx, prev, i), unlockingScript }).validate();
}
function pushValue(script: Script, v: number[]) {
  if (v.length === 1 && ((v[0] >= 1 && v[0] <= 16) || v[0] === 129))
    script.writeNumber(v[0] === 129 ? -1 : v[0]);
  else script.writeBin(v);
}

export class Program {
  private fields: Field[] = [];
  private methods: Method[] = [];
  private defaults: Asset = {};
  constructor(manifest: string, files: Record<string, string>) {
    const doc = parse(manifest, { maxAliasCount: 0 });
    keys(doc, ["state", "methods"]);
    requireValue(
      Array.isArray(doc.state) && doc.state.length <= 16,
      "invalid state",
    );
    for (const f of doc.state) {
      keys(f, ["name", "type", "length", "default"]);
      ident(f.name);
      requireValue(
        !this.fields.some((g) => g.name === f.name),
        "duplicate field",
      );
      const item = field(f.name, f.type, f.length);
      this.fields.push(item);
      if (f.default != null) {
        const v = initial(item, String(f.default));
        valid(item, v);
        this.defaults[f.name] = v;
      }
    }
    requireValue(
      this.fields.some((f) => f.name === "owner" && f.type === "publicKey"),
      "owner publicKey required",
    );
    const count = Object.keys(doc.methods).length;
    requireValue(
      !Array.isArray(doc.methods) && count > 0 && count <= 16,
      "invalid methods",
    );
    for (let i = 0; i < count; i++) {
      const m = doc.methods[i];
      keys(m, ["state", "arguments", "handler"]);
      ident(m.handler);
      const state: string[] = m.state ?? [],
        args: string[] = m.arguments ?? [];
      requireValue(
        Array.isArray(state) &&
          new Set(state).size === state.length &&
          state.every((k) => this.fields.some((f) => f.name === k)),
        "invalid method state",
      );
      requireValue(
        Array.isArray(args) && args.length <= 16 && !args.includes("string"),
        "invalid arguments",
      );
      const code = compile(
        files[m.handler.toLowerCase() + ".bsf"],
        state.length + args.length,
        state.length + 2,
      );
      this.methods.push({ state, args: args.map((t) => field("", t)), code });
    }
  }
  private validate(a: Asset) {
    if (a.role) requireValue(Utils.toUTF8(a.role) === "contract", "invalid contract role");
    requireValue(
      Object.keys(a).length === this.fields.length,
      "wrong state fields",
    );
    for (const f of this.fields) valid(f, a[f.name]);
  }
  create(values: Asset) {
    const a = structuredClone({ ...this.defaults, ...values });
    this.validate(a);
    return a;
  }
  lock(a: Asset) {
    this.validate(a);
    return lock(this.fields, this.methods, a);
  }
  read(o: TransactionOutput) {
    const end = o.lockingScript.chunks.at(-1);
    requireValue(end?.op === 106 && end.data, "missing MAP");
    const chunks = Script.fromBinary(end.data).chunks;
    const start = chunks.length - 2 * this.fields.length;
    requireValue(o.satoshis === 1 && start === 2, "invalid output");
    const a: Asset = {};
    this.fields.forEach(
      (f, i) => (a[f.name] = [...(chunks[start + 2 * i + 1].data ?? [])]),
    );
    requireValue(
      this.lock(a).toHex() === o.lockingScript.toHex(),
      "noncanonical template",
    );
    return a;
  }
  build(a: Asset, id: number, ...args: number[][]) {
    this.validate(a);
    const m = this.methods[id];
    requireValue(
      Number.isInteger(id) && m && m.args.length === args.length,
      "invalid method or arity",
    );
    m.args.forEach((f, i) => valid(f, args[i]));
    const input = new UnlockingScript();
    for (const v of [...m.state.map((k) => a[k]), ...args])
      pushValue(input, [...v]);
    const vm = new Spend({
      sourceTXID: "00".repeat(32),
      sourceOutputIndex: 0,
      sourceSatoshis: 1,
      transactionVersion: 1,
      otherInputs: [],
      outputs: [],
      inputIndex: 0,
      inputSequence: 0xffffffff,
      lockTime: 0,
      lockingScript: LockingScript.fromBinary(m.code),
      unlockingScript: input,
      memoryLimit: 1 << 20,
    });
    while (vm.step()) {}
    const next = structuredClone(a);
    requireValue(vm.stack.length === m.state.length + 2, "wrong result stack");
    m.state.forEach((k, i) => {
      requireValue(vm.stack[i].length === a[k].length, "changed width");
      next[k] = vm.stack[i];
    });
    const [v, auth] = vm.stack.slice(-2);
    requireValue(
      !auth.length || (auth.length === 1 && auth[0] === 1),
      "invalid authorization",
    );
    const payment = v.length ? value(v) : 0;
    const outputs: TransactionOutput[] = [
      { satoshis: 1, lockingScript: this.lock(next) },
    ];
    if (payment)
      outputs.push({
        satoshis: payment,
        lockingScript: LockingScript.fromHex(
          "76a914" + Utils.toHex(Hash.hash160(a.owner)) + "88ac",
        ),
      });
    return { next, payment, authorization: auth.length, outputs };
  }
  unlock(
    tx: Transaction,
    prev: TransactionOutput,
    id: number,
    args: number[][],
    sig: number[] = [],
  ) {
    const r = this.build(this.read(prev), id, ...args);
    requireValue(
      Boolean(sig.length) === Boolean(r.authorization) &&
        tx.outputs.length >= r.outputs.length,
      "wrong authorization or outputs",
    );
    const tail = new Utils.Writer(),
      outs = new Utils.Writer();
    for (const o of tx.outputs.slice(r.outputs.length)) {
      const b = o.lockingScript.toBinary();
      tail.writeUInt64LE(o.satoshis!).writeVarIntNum(b.length).write(b);
    }
    for (const i of tx.inputs)
      outs
        .writeReverse(Utils.toArray(sourceID(i), "hex"))
        .writeUInt32LE(i.sourceOutputIndex);
    const w = new UnlockingScript();
    w.writeBin(tail.toArray()).writeBin(sig);
    pushValue(w, args.flat());
    w.writeNumber(id).writeBin(outs.toArray()).writeBin(preimage(tx, prev));
    tx.inputs[0].unlockingScript = w;
    verifyInput(tx, prev);
    return w;
  }
}
