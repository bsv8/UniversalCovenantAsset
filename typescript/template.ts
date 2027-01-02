import { BigNumber, Script, LockingScript, Utils } from "@bsv/sdk";
import type { Asset, Method, Field, ContractOptions } from "./index.ts";

export function push(data: number[]) {
  return new Script().writeBin(data).toBinary();
}
export const text = (s: string) => Array.from(new TextEncoder().encode(s));
export const maxVariableBytes = 32768;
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
const rest = (d: number, start: number) => asm(pick(d), start, "OP_SPLIT OP_NIP");
const mapPosition = (n: number) => asm(push([n & 255, (n >> 8) & 255, n >> 16]), "OP_BIN2NUM");

function variablePush() {
  return asm("OP_SIZE OP_DUP", 76, "OP_LESSTHAN OP_IF OP_2 OP_NUM2BIN OP_1 OP_SPLIT OP_DROP OP_ELSE",
    "OP_DUP", 256, "OP_LESSTHAN OP_IF OP_2 OP_NUM2BIN OP_1 OP_SPLIT OP_DROP 4c OP_SWAP OP_CAT OP_ELSE",
    "OP_3 OP_NUM2BIN OP_2 OP_SPLIT OP_DROP 4d OP_SWAP OP_CAT OP_ENDIF OP_ENDIF OP_SWAP OP_CAT");
}

function check(d: number, f: Field) {
  if (f.type === "varbytes")
    return asm(pick(d), "OP_SIZE OP_1", maxVariableBytes + 1, "OP_WITHIN OP_VERIFY OP_DROP");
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

export function burnMarker(defaults: Asset) {
  return LockingScript.fromBinary([
    0,
    106,
    ...[
      text(address),
      text("SET"),
      text("app"),
      text("uca"),
      text("standardVersion"),
      [1],
      text("protocol"),
      defaults.protocol,
      text("version"),
      defaults.version,
      text("role"),
      text("burn"),
    ].flatMap(push),
  ]);
}
export function lock(
  fields: Field[],
  methods: Method[],
  a: Asset,
  controller: string,
  defaults: Asset,
  options: ContractOptions,
  carrierField?: string,
  mapAt = 0,
) {
  const map: number[] = [];
  const layout = new Map<string, Field & { offset: number }>();
  const variable = fields.at(-1)?.type === "varbytes";
  let variableAt = 0;
  for (const f of fields) {
    if (f.type === "varbytes") variableAt = map.length + push(text(f.name)).length;
    const v = a[f.name];
    map.push(...push(text(f.name)), ...push(v));
    layout.set(f.name, {
      ...f,
      length: f.type === "varbytes" ? 0 : v.length,
      offset: map.length - v.length,
    });
  }
  const key = (d: number, k = controller) =>
    slice(d, layout.get(k)!.offset, 33);
  function choose(d: number, role: "signer" | "payee") {
    let result = key(d);
    methods.forEach((m, i) => {
      if (!m.terminal && m[role])
        result = asm(
          pick(d + 3),
          i,
          "OP_NUMEQUAL OP_IF",
          key(d, m[role]),
          "OP_ELSE",
          result,
          "OP_ENDIF",
        );
    });
    return result;
  }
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
    const branch = m.args.at(-1)?.type === "varbytes"
      ? []
      : size(4, m.args.reduce((n, f) => n + f.length, 0));
    local.forEach((f, j) => {
      const item = f.type === "varbytes"
        ? asm(rest(j, variableAt), "OP_1 OP_SPLIT OP_SWAP OP_BIN2NUM OP_DUP", 76,
          "OP_LESSTHAN OP_IF OP_DROP OP_ELSE", 76, "OP_NUMEQUAL OP_IF OP_1 OP_ELSE OP_2 OP_ENDIF OP_SPLIT OP_NIP OP_ENDIF")
        : slice(j, f.offset, f.length);
      branch.push(...item);
    });
    let offset = 0;
    m.args.forEach((f, j) => {
      const depth = 4 + local.length + j;
      const item = f.type === "varbytes" ? rest(depth, offset) : slice(depth, offset, f.length);
      branch.push(...item, ...check(0, f));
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
      if (f.type === "varbytes") {
        branch.push(...asm(check(1, f), variableAt, "OP_SPLIT OP_DROP OP_SWAP", variablePush(), "OP_CAT"));
        continue;
      }
      branch.push(...asm(check(1, f), f.offset, "OP_SPLIT"));
      branch.push(
        ...(!variable && f.offset + f.length === map.length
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
  let prefix = asm(
    "OP_DEPTH",
    6,
    "OP_NUMEQUALVERIFY",
    pick(5),
    "OP_SIZE",
    68,
    "OP_LESSTHANOREQUAL OP_VERIFY OP_DROP",
    preimageCheck(),
    variable
      ? asm("OP_DUP", mapPosition(107 + mapAt), "OP_SPLIT OP_NIP OP_SIZE", 52, "OP_SUB OP_SPLIT OP_DROP")
      : asm("OP_DUP OP_SIZE", 52 + map.length, "OP_SUB OP_SPLIT OP_NIP", map.length, "OP_SPLIT OP_DROP"),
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
    choose(3, "signer"),
    "OP_CHECKSIGVERIFY OP_ELSE OP_0 OP_EQUALVERIFY",
    pick(7),
    "OP_0 OP_EQUALVERIFY OP_ENDIF",
  );
  const pay = asm(
    "OP_DUP OP_BIN2NUM OP_0 OP_NUMNOTEQUAL OP_IF",
    check(0, { name: "", type: "uint64", length: 8 }),
    "1976a914 OP_CAT",
    choose(2, "payee"),
    "OP_HASH160 OP_CAT 88ac OP_CAT OP_ELSE OP_DROP OP_0 OP_ENDIF OP_TOALTSTACK",
  );
  let suffix = asm(
    pick(2),
    104,
    "OP_SPLIT OP_NIP OP_SIZE",
    52 + map.length,
    "OP_SUB OP_SPLIT OP_DROP OP_SWAP OP_CAT",
    push(new Utils.Writer().writeUInt64LE(options.carrier ?? 1).toArray()),
    "OP_SWAP OP_CAT OP_FROMALTSTACK OP_CAT",
    pick(7),
    "OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE",
  );
  const carrier = carrierField ? layout.get(carrierField) : undefined;
  if (carrier) {
    prefix = asm(prefix, pick(1), "OP_SIZE", 52, "OP_SUB OP_SPLIT OP_NIP OP_8 OP_SPLIT OP_DROP",
      slice(1, carrier.offset, 8), "OP_EQUALVERIFY");
  }
  if (carrier && !variable) {
    suffix = asm(slice(0, carrier.offset, 8), "OP_DUP OP_BIN2NUM OP_1", 2100000000000001,
      "OP_WITHIN OP_VERIFY OP_SWAP", pick(3), 104, "OP_SPLIT OP_NIP OP_SIZE", 52 + map.length,
      "OP_SUB OP_SPLIT OP_DROP OP_SWAP OP_CAT OP_CAT OP_FROMALTSTACK OP_CAT", pick(7),
      "OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE");
  }
  if (variable) {
    const amount = carrier
      ? asm(slice(0, carrier.offset, 8), "OP_DUP OP_BIN2NUM OP_1", 2100000000000001, "OP_WITHIN OP_VERIFY")
      : push(new Utils.Writer().writeUInt64LE(options.carrier ?? 1).toArray());
    suffix = asm(amount, rest(3, 107), mapPosition(mapAt), "OP_SPLIT OP_DROP OP_ROT OP_CAT OP_SIZE OP_DUP", 65536,
      "OP_LESSTHAN OP_VERIFY OP_3 OP_NUM2BIN OP_2 OP_SPLIT OP_DROP fd OP_SWAP OP_CAT OP_SWAP OP_CAT OP_CAT",
      "OP_FROMALTSTACK OP_CAT", pick(7),
      "OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE");
  }
  let end = asm(auth, pay, suffix);
  methods.forEach((m, id) => {
    if (!m.terminal) return;
    let role =
      layout.get("issuer")?.type === "publicKey" && !m.signer
        ? asm(
            "OP_DUP OP_2 OP_EQUAL OP_IF OP_DROP",
            key(2, "issuer"),
            "OP_ELSE OP_1 OP_EQUALVERIFY",
            key(2),
            "OP_ENDIF",
          )
        : asm("OP_1 OP_EQUALVERIFY", key(2, m.signer));
    if (options.cosignedBurn) {
      role = asm(
        role,
        "OP_DUP OP_HASH160 1976a914 OP_SWAP OP_CAT 88ac OP_CAT",
        pick(10),
        "OP_8 OP_SPLIT OP_ROT OP_EQUALVERIFY OP_BIN2NUM OP_1",
        options.carrier! + 1,
        "OP_WITHIN OP_VERIFY",
      );
    }
    if (carrier) {
      role = asm(role, "OP_DUP OP_HASH160 1976a914 OP_SWAP OP_CAT 88ac OP_CAT",
        slice(4, carrier.offset, 8), "OP_SWAP OP_CAT", slice(10, 0, 34), "OP_EQUALVERIFY");
    }
    const marker = burnMarker(defaults).toBinary();
    const output = new Utils.Writer()
      .writeUInt64LE(0)
      .writeVarIntNum(marker.length)
      .write(marker)
      .toArray();
    end = asm(
      pick(6),
      id,
      "OP_NUMEQUAL OP_IF",
      role,
      pick(8),
      "OP_SIZE OP_1SUB OP_SPLIT 41 OP_EQUALVERIFY 41 OP_CAT OP_SWAP OP_CHECKSIGVERIFY OP_0 OP_EQUALVERIFY OP_DROP",
      push(output),
      pick(7),
      "OP_CAT OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY OP_2DROP OP_2DROP OP_2DROP OP_DROP OP_TRUE OP_ELSE",
      end,
      "OP_ENDIF",
    );
  });
  if (options.carrier) prefix = asm("OP_1 OP_DROP", prefix);
  const burn = options.cosignedBurn;
  if (burn)
    prefix = asm(
      "OP_SIZE OP_1SUB OP_SPLIT 41 OP_EQUALVERIFY 41 OP_CAT",
      push(burn.key),
      "OP_CHECKSIGVERIFY",
      pick(2),
      burn.id,
      "OP_NUMEQUALVERIFY",
      size(1, 36),
      size(5, 34),
      prefix,
    );
  if (methods.some((m) => m.cosigner)) {
    let joint = asm("OP_0 OP_EQUALVERIFY");
    methods.forEach((m, i) => {
      if (m.cosigner)
        joint = asm(
          pick(4),
          i,
          "OP_NUMEQUAL OP_IF OP_SIZE OP_1SUB OP_SPLIT 41 OP_EQUALVERIFY 41 OP_CAT",
          key(1, m.cosigner),
          "OP_CHECKSIGVERIFY OP_ELSE",
          joint,
          "OP_ENDIF",
        );
    });
    prefix = asm(
      "OP_DEPTH OP_7 OP_NUMEQUAL OP_IF OP_TOALTSTACK OP_ELSE OP_0 OP_TOALTSTACK OP_ENDIF",
      prefix,
      "OP_FROMALTSTACK OP_FROMALTSTACK OP_SWAP OP_TOALTSTACK",
      joint,
    );
  }
  const bytes = asm(
    prefix,
    dispatch,
    end,
    "OP_RETURN",
    push(text(address)),
    push(text("SET")),
    map,
  );
  if (bytes.length < 253 || bytes.length > 65535)
    throw Error("unsupported script size");
  if (variable && mapAt === 0)
    return lock(fields, methods, a, controller, defaults, options, carrierField, bytes.length - map.length);
  return LockingScript.fromBinary(bytes);
}
