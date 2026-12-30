# Universal Covenant Asset

Go 根模块 `github.com/bsv8/UniversalCovenantAsset` 和 [TypeScript 源码](typescript/index.ts) 使用同一份 YAML manifest 和仅含原生指令的 BSF 源文件。两端均可独立组装、读取、构造和验证资产输入。仅加载可信程序。应用负责发行授权、来源追踪、服务状态、选币、找零、密钥和广播。

[框架文档](docs/README.md) · [Go ASM 展开与标准库](../BitcoinScriptFunctions/docs/README.md) · [Hub 公共接口](../UniversalCovenantAssetHub/docs/README.md) · [BRC 中文草案](docs/BRC-uca.zh.md) · [English](docs/BRC-uca.md)

Go 还提供[登记树模板](docs/登记树模板.md)，支持由业务脚本确定签名公钥和收款输出。[UFT](../UniversalFungibleToken/README.md) 使用该入口。

## 当前单一所有者模板的数据与方法

顶层 state 的声明顺序就是 MAP SET 的键值顺序。公开合约依次声明 app、standardVersion、protocol、version、role，role 使用 contract。发行声明通过 GenesisMAP 写入 genesis，ReadMAP 按角色和声明顺序解析。每个字段显式声明。当前实现要求 owner 为 publicKey，位置自由。UCA 框架将持有关系交给子协议定义。字段 default 只在创建时补全缺失值。string 为 1 至 255 字节 UTF-8，发行后保持字节宽度。uint8 为单字节，uint64 使用 8 字节小端，限安全整数。publicKey 为 33 字节压缩公钥，bytes64 为 64 字节，bytes 必须声明 2 至 512 的 length。

方法 state 按名称指定取值和返回顺序。未引用字段自动继承。方法参数按 arguments 顺序拼接。handler 返回同序等宽字段、卖家收款和授权。授权 0 要求空签名，1 要求原 owner 签署资产输入。输出 0 自复制 1 sat 契约。付款为正时输出 1 必须足额付给原 owner。其余输出序列化合计最多 68 字节。

## 调用顺序

| Go | TypeScript | 用途 |
| --- | --- | --- |
| uca.Load(os.DirFS(dir)) | new Program(manifestText, bsfFiles) | bsfFiles 以小写文件名含 .bsf 为键，文本为值 |
| p.New(values) | p.create(values) | 合并初值，Go 用 Asset 即 map[string][]byte，TS 用 Record<string, number[]> |
| p.Lock(a) | p.lock(a) | 生成锁定脚本 |
| p.Read(output) | p.read(output) | 按 MAP 推送边界读取并重建完整模板 |
| p.Build(a, id, args...) | p.build(a, id, ...args) | 执行方法并返回后继资产、必要输出、付款与授权 |
| p.Unlock(tx, id, args, ownerSig) | p.unlock(tx, prev, id, args, ownerSig) | 装配并验证输入 0。Go 在输入上提供前序输出，TS 显式传入 |
| uca.VerifyInput(tx, i) | verifyInput(tx, prev, i) | 逐个输入验证，资金输入另签 |

固定交易后使用 ALL 与 FORKID 组合的签名摘要，签名为 DER 后附 0x41。TS 的 preimage(tx, prev, i) 返回预映像，双 SHA-256 后得到摘要。无授权时传 nil 或空数组。输入 0 的栈从底到顶为 `tail ownerSig args id prevouts preimage`。对旧输出使用能重建其原始程序的模板。

## 本地使用

在根目录运行 `go build ./...`。在 typescript 目录执行 `pnpm install --frozen-lockfile` 和 `pnpm check`。TS 使用 ESM 源码入口，开发环境为 Node.js 24。

```sh
go run ./cmd/uca ../KeymasterNameProtocol/kmn
go run ./cmd/uca DIR JSON_NAME_TO_HEX [METHOD ARG_HEX...]
```

首条命令查看字段与 handler。第二种形式传入字段名到十六进制值的 JSON 对象，查看实例偏移、锁定脚本以及可选方法的必要输出。偏移从 SET 后第一项键名的推送指令计算。CLI 不接收私钥。
