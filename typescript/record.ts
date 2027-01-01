import {
  BigNumber,
  Curve,
  ECDSA,
  Hash,
  LockingScript,
  PrivateKey,
  PublicKey,
  Signature,
  Transaction,
  UnlockingScript,
  Utils,
} from "@bsv/sdk";
import { parse } from "yaml";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const bytes = (s: string) => Array.from(encoder.encode(s));
const text = (a: number[]) => decoder.decode(Uint8Array.from(a));
const reserved = new Set([
  "app",
  "protocol",
  "version",
  "author",
  "revision",
  "signature",
]);
const placeholder = "0".repeat(128);
function check(ok: unknown): asserts ok {
  if (!ok) throw Error("invalid signed MAP record");
}
function validText(s: string) {
  return typeof s === "string" && !s.includes("\0") && text(bytes(s)) === s;
}
export type RecordSnapshot = {
  author: string;
  revision: bigint;
  fields: Map<string, string | Uint8Array>;
};
function digest(t: Transaction, network: string, script: LockingScript) {
  check(
    (network === "main" || network === "test") &&
      t.inputs.length &&
      t.outputs[0]?.satoshis === 0,
  );
  const tx = new Transaction(
    t.version,
    t.inputs.map((i) => ({ ...i, unlockingScript: new UnlockingScript() })),
    t.outputs.map((o, i) => (i ? o : { ...o, lockingScript: script })),
    t.lockTime,
  );
  const tag = Hash.sha256(bytes("keymaster.map.record.v1"));
  return new BigNumber(
    Hash.sha256([...tag, ...tag, network === "test" ? 1 : 0, ...tx.toBinary()]),
  );
}
export class RecordProgram {
  private header: string[];
  private binary: boolean;
  constructor(manifest: string) {
    const spec = parse(manifest);
    check(
      spec?.kind === "record" &&
        typeof spec.protocol === "string" &&
        /^[a-z][a-z0-9_]{0,31}$/.test(spec.protocol) &&
        Number.isInteger(spec.version) &&
        spec.version >= 1 &&
        spec.version <= 255 &&
        Object.keys(spec).length === 4,
    );
    check(
      spec.dynamic?.key === "string" &&
        ["bytes", "string"].includes(spec.dynamic.value) &&
        Object.keys(spec.dynamic).length === 2,
    );
    this.binary = spec.dynamic.value === "bytes";
    this.header = [
      "1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5",
      "SET",
      "app",
      "keymaster",
      "protocol",
      spec.protocol,
      "version",
      String(spec.version),
    ];
  }
  private encode(s: RecordSnapshot, sig: string) {
    check(
      /^(02|03)[0-9a-f]{64}$/.test(s.author) &&
        PublicKey.fromString(s.author).validate(),
    );
    check(
      typeof s.revision === "bigint" &&
        s.revision > 0n &&
        s.revision <= 0x7fffffffffffffffn,
    );
    const lock = new LockingScript();
    lock.writeOpCode(0).writeOpCode(106);
    for (const v of [
      ...this.header,
      "author",
      s.author,
      "revision",
      String(s.revision),
    ])
      lock.writeBin(bytes(v));
    const keys = [...s.fields.keys()]
      .map((k) => ({ k, sort: Utils.toHex(bytes(k)) }))
      .sort((a, b) => (a.sort < b.sort ? -1 : a.sort > b.sort ? 1 : 0));
    for (const { k } of keys) {
      check(validText(k) && k.split(".").every(Boolean) && !reserved.has(k));
      const v = s.fields.get(k)!;
      check(
        this.binary
          ? v instanceof Uint8Array
          : typeof v === "string" && validText(v),
      );
      lock
        .writeBin(bytes(k))
        .writeBin(typeof v === "string" ? bytes(v) : Array.from(v));
    }
    lock.writeBin(bytes("signature")).writeBin(bytes(sig));
    return lock;
  }
  template(s: RecordSnapshot) {
    return this.encode(s, placeholder);
  }
  sign(t: Transaction, network: string, s: RecordSnapshot, key: PrivateKey) {
    const lock = this.template(s);
    check(
      key.toPublicKey().toString() === s.author &&
        lock.toHex() === t.outputs[0]?.lockingScript.toHex(),
    );
    const sig = ECDSA.sign(digest(t, network, lock), key, true);
    return this.encode(
      s,
      Utils.toHex([...sig.r.toArray("be", 32), ...sig.s.toArray("be", 32)]),
    );
  }
  async signWithVault(
    t: Transaction,
    network: string,
    s: RecordSnapshot,
    signDER: (hash: number[]) => Promise<number[]>,
  ) {
    const lock = this.template(s);
    check(lock.toHex() === t.outputs[0]?.lockingScript.toHex());
    const hash = digest(t, network, lock);
    const sig = Signature.fromDER(await signDER(hash.toArray("be", 32)));
    check(
      sig.s.cmp(new Curve().n.ushrn(1)) <= 0 &&
        ECDSA.verify(hash, sig, PublicKey.fromString(s.author)) &&
        this.template(s).toHex() === lock.toHex() &&
        digest(t, network, lock).cmp(hash) === 0,
    );
    return this.encode(
      s,
      Utils.toHex([...sig.r.toArray("be", 32), ...sig.s.toArray("be", 32)]),
    );
  }
  verify(t: Transaction, network: string): RecordSnapshot {
    const lock = t.outputs[0]?.lockingScript;
    check(lock);
    // The SDK treats data after OP_RETURN as opaque when parsing the full script.
    const chunks = LockingScript.fromBinary(
      lock.toBinary().slice(2),
    ).chunks.slice(this.header.length);
    check(chunks.length >= 6 && chunks.length % 2 === 0);
    const value = (i: number) => text(chunks[i].data ?? []);
    const s: RecordSnapshot = {
      author: value(1),
      revision: BigInt(value(3)),
      fields: new Map(),
    };
    for (let i = 4; i < chunks.length - 2; i += 2) {
      s.fields.set(
        value(i),
        this.binary ? Uint8Array.from(chunks[i + 1].data ?? []) : value(i + 1),
      );
    }
    const hex = value(chunks.length - 1);
    check(
      /^[0-9a-f]{128}$/.test(hex) &&
        this.encode(s, hex).toHex() === lock.toHex(),
    );
    const sig = new Signature(
      new BigNumber(hex.slice(0, 64), 16),
      new BigNumber(hex.slice(64), 16),
    );
    check(
      sig.s.cmp(new Curve().n.ushrn(1)) <= 0 &&
        ECDSA.verify(
          digest(t, network, this.template(s)),
          sig,
          PublicKey.fromString(s.author),
        ),
    );
    return s;
  }
}
