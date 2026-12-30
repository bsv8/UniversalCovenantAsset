# BRC-XXX · Universal Covenant Asset (UCA) — State and Calling Conventions for Self-Replicating Asset Covenants

[中文](BRC-uca.zh.md) · [Project overview](README.md)

**Status** Local UCA V1 draft. No submission has been made. XXX is a placeholder. The number and authors are unspecified.

## 1. Abstract

This proposal defines a common MAP data layout, method invocation and transaction output rules for self-replicating asset covenants on BSV. A subprotocol describes fields and methods in a manifest and implements state transitions in Bitcoin Script. A wallet executes a method locally to determine the successor state, payment and required signatures. At spend time, the locking script executes the same method and checks the transaction.

## 2. Motivation and scope

A wallet encountering a custom locking script needs to identify the asset, obtain a trusted calling convention, construct a successor transaction and verify delivery. UCA places these shared steps in a template. Each subprotocol defines its operations, authorization rules and interactions between operations. For example, kmn clears the listing price on purchase.

This proposal uses [BRC-21 Push TX](https://github.com/bsv-blockchain/BRCs/blob/master/scripts/0021.md) to verify the transaction preimage and draws on the replication and payment constraints of [BRC-226](https://github.com/bsv-blockchain/BRCs/blob/master/tokens/0226.md). UCA leaves name registration, markets, renewal, issuance trust anchors and indexing services to other specifications.

## 3. Terminology and conformance

MUST, MUST NOT, SHOULD and MAY indicate requirements, prohibitions, recommendations and options respectively. Sections 4 through 9 define interoperability requirements for the current single-owner template except where marked as examples or implementation notes. Indices start at zero. Stack diagrams run from bottom to top, left to right. `||` denotes byte concatenation. HASH256 applies SHA-256 twice.

- A **program** combines a specific template version, a subprotocol declaration and method bytecode.
- An **asset instance** starts at an issuance output recognized by the subprotocol and continues through designated successors. Its current outpoint identifies the spendable output.
- Each **subprotocol** defines control, authorization and payment recipients. UCA does not require a global `owner` field.

Sections 4–9 specify the current single-owner template used by kmn. Within this template, `owner` is the public key used for authorization and seller payment before the transition. Public methods may permit other parties to initiate spends. The [UFT design](../../UniversalFungibleToken/docs/README.md) records owners in individual leaves and has no transaction encoding in this template.

## 4. Asset output and discovery

Issuance and successor asset outputs MUST carry 1 sat each. The locking script length is 253 to 65,535 bytes.

All persistent contract state MUST reside in one trailing [MAP SET](https://github.com/rohenaz/map) record in the same locking script. The program MUST complete all checks and leave a successful result before the top-level OP_RETURN. It MUST NOT store a separate UCA header, state blob or duplicate key for indexing.

```text
<Covenant Program> OP_RETURN
"1PuQa7K62MiKCtssSLKy1kh56WWU7MtUR5" "SET"
<field name>      <field value> ...
```

Every MAP SET MUST start with the ordered keys `app`, `standardVersion`, `protocol`, `version`, `role`. Values are ASCII `uca`, byte 0x01, the protocol identifier, a single version byte and an ASCII role. Spendable outputs use `contract`. A subprotocol MAY define a separate issuance-only 0 sat output with OP_FALSE OP_RETURN, the same MAP address, SET and the same header with role `genesis`. Its payload follows the subprotocol declaration. Indexers MUST check each output independently. A match does not authenticate issuance.

Each item is a separate push. For contracts every key and value after SET follows manifest state order. The chain determines the network.

Methods may reference any declared field. A default supplies an initial value that the caller can override. Reads and transitions MUST NOT reapply defaults. Changing a label does not change program code.

Parsers MUST locate MAP using script instructions and push lengths and preserve binary values verbatim. Bytes such as 0x6a inside a value are data. Wallets MUST check field order, names, widths and types and compare the full locking script byte for byte against a reconstruction from a trusted program. They MUST NOT sign for an unknown version or unmatched script as a known program. Recipients MUST also authenticate issuance under the subprotocol. Third-party indexes may expose only a subset of fields.

## 5. Subprotocol declaration

The manifest MUST supply ordered `state` and numbered `methods`. Field and handler names are case-sensitive and match `[A-Za-z][A-Za-z0-9_]{0,31}`. Field names MUST be unique.

- Declare 1 to 16 fields with names and types. The single-owner template requires an explicit owner of type publicKey at any position.
- A program defines 1 to 16 methods numbered consecutively from 0. Each declares a `handler` and 0 to 16 ordered types in `arguments`. Numbers are local to the program. UCA reserves no method number for transfers or sales.
- Each state declaration maps to a named mutable MAP field. Method arguments are concatenated in declaration order without separators. Decoders MUST check the total width and individual types.

| Type | Bytes | Encoding |
| --- | ---: | --- |
| uint8 | 1 | Raw unsigned byte |
| string | 1–255 | State only, UTF-8, fixed byte width at issuance |
| publicKey | 33 | Compressed public key with prefix 02 or 03 |
| uint64 | 8 | Unsigned little-endian integer, restricted to 0 through 2^53−1 in V1 |
| bytes64 | 64 | Raw bytes |
| bytes | 2 to 512 | State only, fixed width specified by length |

A method’s `state` lists names from the top-level `state` in stack order. Names MUST exist and MUST NOT repeat. An empty or omitted list gives the handler no state fields. N below counts these names in the same order on entry and return. The framework MUST preserve unlisted fields verbatim and independently use the original owner for authorization and payment.

## 6. Method execution

The wallet and covenant MUST execute the same method bytecode on the same ordered inputs. A method MUST access only its fields, arguments and temporary values. It MUST remove its own alternate stack entries and return exactly the following result.

```text
in   field[0] ... field[N-1] arg[0] ... arg[M-1]
out  next[0]  ... next[N-1]  payment authorization
```

Each successor field MUST retain its declared type. Payment is an empty stack item or a satoshi amount encoded as uint64. A numeric value of zero requires no payment. Authorization is a minimally encoded Script number.

| Authorization | Required transaction signatures for the asset input |
| ---: | --- |
| 0 | None |
| 1 | Current owner |


Implementations MUST reject unknown methods, failed execution, invalid results and missing required authorization. Funding inputs satisfy their own locking conditions independently.

## 7. Spending and unlocking

The asset MUST occupy input 0, followed by any funding inputs. The unlocking script MUST push six items in the following order, including slots for empty items.

```text
tail ownerSig args id prevouts preimage
```

| Item | Contents |
| --- | --- |
| tail | Serialized outputs following the required outputs in Section 8, at most 68 bytes in total |
| ownerSig | DER signature for input 0 by the current owner followed by 0x41 for authorization 1. MUST be empty for authorization 0 |
| args | Concatenated arguments, empty for a method with no arguments |
| id | Method number minimally encoded as a Script number |
| prevouts | All outpoints in input order, each a 32-byte TXID in transaction serialization order followed by a 4-byte little-endian output index |
| preimage | Input 0 signature preimage using SIGHASH_ALL with FORKID (0x41) |

The covenant MUST bind the preimage to the spend using Push TX, check that HASH256(prevouts) equals hashPrevouts and verify that the first outpoint matches the current input reference. It MUST verify the signatures required by the result in Section 6. Builders MUST NOT push a separate successor state.

## 8. Succession and payment

1. The covenant reads the current locking script including MAP from the verified preimage’s scriptCode and passes the selected values in method order to the method. Output 0 MUST preserve the program, OP_RETURN, MAP prefix, field names, order and push encodings. Only the values listed by the method are replaced with the equal-width results of the method.
2. For a positive payment, output 1 MUST pay the exact amount to the **current owner's** P2PKH script. For zero payment, only output 0 is required.
3. Serialize the required outputs individually in transaction order and append tail. Each output contains an 8-byte little-endian value, a CompactSize script length and the script. Omit the output count. HASH256 of the resulting bytes MUST equal hashOutputs in the preimage.

The output commitment covers tail. Applications MUST independently check recipients, amounts and change in tail. Track the instance through output 0 of the spending transaction only.

## 9. Issuance, upgrades and security

An issuance transaction has no predecessor covenant to prove issuance authority. Wallets MUST authenticate issuance under the subprotocol and verify that the current output is unspent. Indexers MAY locate candidates by network, protocol, version, issuer and asset key. They SHOULD retain the issuance outpoint to distinguish instances sharing a name.

Wallets MUST pin the trusted program and template version. A protocol name and version alone cannot authenticate code. Changing the template or method bytecode changes the locking script. An ordinary successor transaction MUST NOT upgrade the program this way. Signers SHOULD inspect the method, next owner, all outputs and miner fee. Public state and unlocking arguments MUST NOT contain secrets.

## 10. Example and interoperability checks

[kmn V1](../../BSV8_Engineering/docs/KeymasterNameProtocol/BRC-kmn.md) uses a single byte 0x01 for each version. The last four MAP pairs are shown below.

```text
05 6f776e6572             21 <owner:33>
06 697373756572           21 <issuer:33>
0b 6365727469666963617465 48 <certificate:72>
05 7072696365             08 0a00000000000000
```

Method 2 is BUY. Alice lists for 10 sat and the payer designates Bob as recipient. BUY declares `state: [owner, price]`. The framework carries the certificate forward.

```text
in   Alice 0a00000000000000 Bob
out  Bob   0000000000000000 0a00000000000000 0
```

Output 0 delivers the 1 sat successor to Bob. Output 1 pays Alice 10 sat. The tail begins at output 2. Paying the seller 9 or 11 sat, substituting a different payee or retaining the listing price should each fail verification.

## 11. Reference implementation and status

The [Go template](../template.go) and [runtime](../runtime.go) use the full MAP layout. The [kmn end-to-end scenario](../../BSV8_Engineering/e2e/kmn/README.md) checks the MAP pairs and business results for each asset output. Separate [MAP indexing experiments](钱包接入与验证.md#map-发现与索引) cover field extraction and subscriptions only.

Go and [TypeScript](../typescript/index.ts) resolve method field names to indices and compute relative offsets from declaration order and push encodings. Each field name appears once as a MAP key per locking script. The program uses numeric offsets to read and replace fixed-width values while preserving keys and push prefixes. No additional field mapping table is stored on chain.
