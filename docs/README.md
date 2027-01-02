# Universal Covenant Asset（UCA）

[资产与签名 MAP 的划分依据](资产与记录.md) · [KMP 与动态 KV 记录](签名记录.md) · [KMF 与全文修订](签名记录.md#kmf-v2-频道合约)

UCA 用同一段 Bitcoin Script 计算资产的下一状态。钱包在本地运行它，得到应生成的输出和需要的签名。花费时，当前 UTXO 的锁定脚本再次运行这段代码，核对实际交易是否交付相同的资产、付足款项并满足授权条件。

**UCA V1 采用每个输出一条 MAP SET，合约使用 role=contract，发行声明使用 role=genesis。** 合约锁定脚本布局为 `<Covenant Program> OP_RETURN <MAP>`。所有字段均由子协议显式声明。子协议定义持有关系、授权依据和收款人，UCA 公共协议头不要求 `owner`。

**Go 提供两种模板。** kmn 通过 manifest 加载单一 owner 模板，Go 和 TypeScript 都支持。使用 [Go 登记树模板](登记树模板.md) 的 [UFT V1 与 V2](../../UniversalFungibleToken/docs/README.md) 从叶子或发行字段确定签名和回款对象，无需全局 owner。Registry 暂无 TypeScript 实现。详见[布局与更新](交易布局与调用约定.md#全量-map-布局)和[索引能力](钱包接入与验证.md#map-发现与索引)。

Go 和 TypeScript 模板与 [kmn](../../BSV8_Engineering/docs/KeymasterNameProtocol/README.md) 共用这一布局。两端都按字段名访问内存数据。Program.Read 只接受与当前模板逐字节匹配的输出。

**BRC 草案**　[中文版](BRC-uca.zh.md) · [English](BRC-uca.md)

可变承载金额由 [manifest 的 carrierField](交易布局与调用约定.md#可变承载金额) 启用，合约可以增加余额，或按自身规则分次付款并保留后继输出。

UCA 不强制任何业务方法。公共操作与具体方法之间的适配见 [UCA Hub](../../UniversalCovenantAssetHub/docs/README.md)。

## 从哪里开始

| 我想了解 | 阅读入口 |
| --- | --- |
| 如何声明登记树、分配叶子并验证两处更新 | [登记树模板](登记树模板.md) |
| 如何展开 ASM、引用片段和使用标准库 | [ASM 展开与标准库](../../BitcoinScriptFunctions/docs/README.md) |
| 子协议如何只用一个 manifest 和几段 ASM 定义 | [编写子协议](编写子协议.md) |
| 资产在链上如何识别，参数和签名按什么顺序入栈 | [交易布局与调用约定](交易布局与调用约定.md) |
| 字段名写几次，如何由声明计算偏移 | [变量名和偏移量](交易布局与调用约定.md#变量名和偏移量存在哪里) |
| 只用三条指令如何完成挂牌，购买和续费分别验证什么 | [kmn 脚本详解](../../BSV8_Engineering/docs/KeymasterNameProtocol/脚本详解.md) |
| 钱包怎样构造交易、验签和追踪归属 | [钱包接入与验证](钱包接入与验证.md) |
| 命令行与模块导入 | [Go 工具使用说明](../README.md) |

## 一次购买如何执行

假设 Alice 挂牌 10 sat，付款人指定 Bob 接收。钱包已经核实当前输出属于 Alice，使用可信的 kmn 程序读取它。

```text
           方法 state [Alice, 10] + 参数 [Bob]
                                │
                        BUY 业务脚本
                                │
              [Bob, 0] + 付款 10 + 授权 0
                         ╱                ╲
             钱包构造交易                  节点验证花费
         输出 0 给 Bob，1 sat           重建后继锁定脚本
         输出 1 给 Alice，10 sat        检查原所有者回款
         补资金输入及找零                比较完整输出承诺
```

BUY 的方法 state 为 [owner, price]。框架继承凭证 C，业务栈无需接收或返回凭证。

这里有三个易混淆的数字。1 sat 是资产输出面额，10 sat 是卖家应收金额，授权 0 表示本次购买无需卖家或供应商另签资产输入。付款人仍需授权资金输入。后继价格归零由 kmn 的 BUY 代码决定。

## 职责与源码

| 部分 | 负责的工作 | 源码 |
| --- | --- | --- |
| 子协议 | 定义状态、方法编号、参数、业务变更、应付金额及所需授权 | [kmn 协议目录](../../KeymasterNameProtocol/kmn/) |
| 加载器 | 解析声明，检查栈访问，组装各方法的原生指令 | [manifest.go](../manifest.go) |
| 钱包侧运行时 | 识别模板，执行方法，返回必要输出，组装并验证资产输入 | [runtime.go](../runtime.go) |
| 链上模板 | 校验预映像，分发方法，执行授权、自复制和输出校验 | [template.go](../template.go) · [script.go](../script.go) |
| 接入方 | 核验可信来源、服务有效性、收付款意图，管理密钥和网络 | [kmn 根包](../../KeymasterNameProtocol/kmn.go) · [交易构造实例](../../BSV8_Engineering/e2e/kmn/main.go) |

UCA 将 [BRC-21 Push TX](https://github.com/bsv-blockchain/BRCs/blob/master/scripts/0021.md) 封装到模板里，沿用 [BRC-226](https://github.com/bsv-blockchain/BRCs/blob/master/tokens/0226.md) 的自复制与强制付款思路。开发者直接编写 Bitcoin Script，框架生成方法分发和公共校验逻辑。子协议自行决定方法组合及其相互影响。

## 已验证范围

[TypeScript 实现](../typescript/index.ts)与 Go 端通过[独立签名及互验](../../BSV8_Engineering/parity/KeymasterNameProtocol/README.md)对照。[UCA 单元场景](../../BSV8_Engineering/unit/uca/README.md)覆盖加载器、栈边界和独立计数器协议。[kmn 单元场景](../../BSV8_Engineering/unit/kmn/README.md)覆盖完整签名花费、连续状态变化和违规交易拒绝。[BSV testnet 联合验收](../../BSV8_Engineering/e2e/kmn/README.md)覆盖真实广播、逐笔原文回读、状态核对和资金归集。当前 kmn 单一所有者模板已通过测试网广播与原文回读，验收不要求入块。验收边界见[如何判断验证结果](钱包接入与验证.md#如何判断验证结果)。

当前仅加载本地可信协议。没有通用的链上程序下载、自动公钥索引或正式钱包接入。测试结果不代表任意第三方脚本均安全，也不构成独立安全审计。
