import { BigNumber, Script, LockingScript } from "@bsv/sdk";
import type { Asset, Method, Field } from "./index.ts";

export function push(data: number[]) {
  return new Script().writeBin(data).toBinary();
}
export const text = (s: string) => Array.from(new TextEncoder().encode(s));
export const address = "1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5";

function asm(...parts: (string | number | bigint | number[])[]) {
  return parts.flatMap((p) => {
    if (Array.isArray(p)) return p;
    if (typeof p === "string") return Script.fromASM(p.trim()).toBinary();
    return new Script().writeBn(new BigNumber(p.toString(), 10)).toBinary();
  });
}

// sCrypt Tx.checkPreimage public constants. Keep minimal DER length after reversing.
function preimageCheck() {
  const r = "1008ce7480da41702918d1ec8e6849ba32b4d65b1e40dc669c31a1e6306b266c";
  const d = 0x26f00fe2340a84335ebdf30f57e9bb58487117b29355718f5e46bf5168d7df97n;
  const inv =
    0xc8ffdbaa05d93aa4ede79ec58f06a72562048b775a3507c2bf44bde4f007c40an;
  const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const reverse = "OP_1 OP_SPLIT ".repeat(31) + "OP_SWAP OP_CAT ".repeat(31);
  return asm(
    "OP_DUP OP_HASH256",
    reverse,
    "00 OP_CAT OP_BIN2NUM",
    BigInt("0x" + r) * d,
    "OP_ADD",
    inv,
    "OP_MUL",
    n,
    "OP_MOD OP_DUP",
    n >> 1n,
    "OP_GREATERTHAN OP_IF",
    n,
    "OP_SWAP OP_SUB OP_ENDIF OP_SIZE OP_TOALTSTACK",
    32,
    "OP_NUM2BIN",
    reverse,
    32,
    "OP_FROMALTSTACK OP_SUB OP_SPLIT OP_NIP OP_SIZE OP_SWAP OP_CAT",
    "0220" +
      r +
      "02 OP_SWAP OP_CAT OP_SIZE OP_SWAP OP_CAT 30 OP_SWAP OP_CAT 41 OP_CAT",
    "02ba79df5f8ae7604a9830f03c7933028186aede0675a16f025dc4f8be8eec0382 OP_CHECKSIGVERIFY",
  );
}

const pick = (d: number) => asm(d, "OP_PICK");
const slice = (d: number, start: number, n: number) =>
  asm(pick(d), start, "OP_SPLIT OP_NIP", n, "OP_SPLIT OP_DROP");
const size = (d: number, n: number) =>
  asm(pick(d), "OP_SIZE", n, "OP_NUMEQUALVERIFY OP_DROP");
function check(d: number, f: Field) {
  const s = size(d, f.length);
  if (f.type === "publicKey")
    return asm(
      s,
      slice(d, 0, 1),
      "OP_DUP OP_2 OP_EQUAL OP_SWAP OP_3 OP_EQUAL OP_BOOLOR OP_VERIFY",
    );
  if (f.type === "uint64")
    return asm(
      s,
      pick(d),
      "OP_DUP OP_BIN2NUM OP_DUP OP_8 OP_NUM2BIN OP_ROT OP_EQUALVERIFY OP_0",
      1n << 53n,
      "OP_WITHIN OP_VERIFY",
    );
  return s;
}

export function lock(fields: Field[], methods: Method[], a: Asset) {
  const map: number[] = [];
  const layout = new Map<string, Field & { offset: number }>();
  for (const f of fields) {
    const v = a[f.name];
    map.push(...push(text(f.name)), ...push(v));
    layout.set(f.name, {
      ...f,
      length: v.length,
      offset: map.length - v.length,
    });
  }
  const owner = layout.get("owner")!.offset;
  const groups = new Map<string, number[]>();
  methods.forEach((m, id) => {
    const k = JSON.stringify([m.state, m.args.map((f) => f.type)]);
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k)!.push(id);
  });
  let dispatch: number[] = [];
  for (const ids of groups.values()) {
    const m = methods[ids[0]],
      local = m.state.map((k) => layout.get(k)!);
    const branch = size(
      4,
      m.args.reduce((n, f) => n + f.length, 0),
    );
    local.forEach((f, j) => branch.push(...slice(j, f.offset, f.length)));
    let offset = 0;
    m.args.forEach((f, j) => {
      branch.push(
        ...slice(4 + local.length + j, offset, f.length),
        ...check(0, f),
      );
      offset += f.length;
    });
    const depth = 3 + local.length + m.args.length;
    let run = asm(pick(depth), ids[0], "OP_NUMEQUALVERIFY", m.code);
    for (const id of ids.slice(1))
      run = asm(
        pick(depth),
        id,
        "OP_NUMEQUAL OP_IF",
        methods[id].code,
        "OP_ELSE",
        run,
        "OP_ENDIF",
      );
    branch.push(...asm(run, "OP_TOALTSTACK OP_TOALTSTACK", pick(local.length)));
    for (const f of local.reverse()) {
      branch.push(...asm(check(1, f), f.offset, "OP_SPLIT"));
      branch.push(
        ...(f.offset + f.length === map.length
          ? asm("OP_DROP OP_SWAP OP_CAT")
          : asm(f.length, "OP_SPLIT OP_NIP OP_ROT OP_SWAP OP_CAT OP_CAT")),
      );
    }
    branch.push(...asm("OP_FROMALTSTACK OP_FROMALTSTACK"));
    if (!dispatch.length) {
      dispatch = branch;
      continue;
    }
    const match = asm(pick(3), ids[0], "OP_NUMEQUAL");
    for (const id of ids.slice(1))
      match.push(...asm(pick(4), id, "OP_NUMEQUAL OP_BOOLOR"));
    dispatch = asm(match, "OP_IF", branch, "OP_ELSE", dispatch, "OP_ENDIF");
  }
  // tail ownerSig args id prevouts preimage -> ... MAP; save hashOutputs.
  const prefix = asm(
    "OP_DEPTH",
    6,
    "OP_NUMEQUALVERIFY",
    pick(5),
    "OP_SIZE",
    68,
    "OP_LESSTHANOREQUAL OP_VERIFY OP_DROP",
    preimageCheck(),
    "OP_DUP OP_SIZE",
    52 + map.length,
    "OP_SUB OP_SPLIT OP_NIP",
    map.length,
    "OP_SPLIT OP_DROP",
    pick(2),
    "OP_HASH256",
    slice(2, 4, 32),
    "OP_EQUALVERIFY",
    slice(2, 0, 36),
    slice(2, 68, 36),
    "OP_EQUALVERIFY",
    pick(1),
    "OP_SIZE",
    40,
    "OP_SUB OP_SPLIT OP_NIP",
    32,
    "OP_SPLIT OP_DROP OP_TOALTSTACK",
  );
  const auth = asm(
    "OP_DUP OP_1 OP_EQUAL OP_IF OP_DROP",
    pick(7),
    "OP_SIZE OP_1SUB OP_SPLIT 41 OP_EQUALVERIFY 41 OP_CAT",
    slice(3, owner, 33),
    "OP_CHECKSIGVERIFY OP_ELSE OP_0 OP_EQUALVERIFY",
    pick(7),
    "OP_0 OP_EQUALVERIFY OP_ENDIF",
  );
  const pay = asm(
    "OP_DUP OP_BIN2NUM OP_0 OP_NUMNOTEQUAL OP_IF",
    check(0, { name: "", type: "uint64", length: 8 }),
    "1976a914 OP_CAT",
    slice(2, owner, 33),
    "OP_HASH160 OP_CAT 88ac OP_CAT OP_ELSE OP_DROP OP_0 OP_ENDIF OP_TOALTSTACK",
  );
  const suffix = asm(
    pick(2),
    104,
    "OP_SPLIT OP_NIP OP_SIZE",
    52 + map.length,
    "OP_SUB OP_SPLIT OP_DROP OP_SWAP OP_CAT",
    push([1, 0, 0, 0, 0, 0, 0, 0]),
    "OP_SWAP OP_CAT OP_FROMALTSTACK OP_CAT",
    pick(7),
    "OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE",
  );
  const bytes = asm(
    prefix,
    dispatch,
    auth,
    pay,
    suffix,
    "OP_RETURN",
    push(text(address)),
    push(text("SET")),
    map,
  );
  if (bytes.length < 253 || bytes.length > 65535)
    throw Error("unsupported script size");
  return LockingScript.fromBinary(bytes);
}
