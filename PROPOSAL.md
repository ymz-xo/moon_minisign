# moon_minisign 项目申报书

## 基本信息

- **项目名称**：moon_minisign — 纯 MoonBit 实现的 Minisign 文件数字签名与验证库及 CLI 工具
- **参赛者**：ymz-xo
- **GitHub 仓库链接**：https://github.com/ymz-xo/moon_minisign
- **项目方向**：安全基础设施 / 密码学与开源软件分发验证基础库
- **是否为移植项目**：是（参照 `jedisct1/minisign` 协议格式与 `minisign-verify` 行为规范）

## 项目简介

`minisign` 是一种轻量级、高安全性的数字签名工具与文件签名格式，广泛用于开源软件包、二进制发行版与脚本的完整性防篡改校验（如 Zig、OpenBSD、libsodium 等生态）。相比传统的 GPG，Minisign 密钥短小直观、签名格式极简且内置可信注释（trusted comment）与预哈希大文件校验机制，不易因复杂配置引入安全漏洞。

目前 `mooncakes.io` 生态中尚无原生 Minisign 实现（已于 2026-12-03 查重确认）。本项目计划用纯 MoonBit（零外部 C 运行时依赖，兼容 Native / Wasm / JS 多后端）完整实现 Minisign 密钥与签名文件格式编解码、核心密码学原语（Ed25519、BLAKE2b-512、scrypt）及签名/验签接口，同时提供可直接运行的 CLI 工具，填补 MoonBit 生态在软件供应链签名验证组件上的空白。

## 核心功能范围

1. **核心密码学原语（纯 MoonBit 实现，无外部依赖）**
   - `BLAKE2b` 哈希算法（RFC 7693，支持任意输出长度，覆盖 256/512 位标准向量）
   - `Ed25519` 数字签名与验证（RFC 8032，涵盖签名生成、验签、公钥推导与边界校验）
   - `scrypt` 密钥派生函数（RFC 7914，用于 Minisign 加密私钥文件的口令加解密）
2. **Minisign 协议格式解析与序列化**
   - 公钥格式解析与编码（Base64 单行公钥字符串及 `.pub` 文件）
   - 私钥文件（`.key`）解析与生成（支持口令加密模式与非加密模式、校验和验证）
   - 签名文件（`.minisig`）解析与生成（支持 Legacy 非预哈希模式与 Blake2b Prehashed 模式、untrusted comment 与 trusted comment 联合签名校验）
3. **易用的库 API 与 CLI 命令行工具**
   - 库 API：支持密钥对生成、消息/文件签名、公钥验证、可信注释提取与严格错误类型返回
   - CLI 工具：提供 `generate`、`sign`、`verify` 子命令，支持标准 `.pub` / `.key` / `.minisig` 文件读写
4. **工程化验证与测试闭环**
   - RFC 7693 / RFC 8032 / RFC 7914 官方测试向量全覆盖单元测试
   - 与官方 `minisign` 工具的字节级交叉互验差分测试（官方签名由本项目验签、本项目签名由官方验签）
   - 异常/篡改输入回归测试（篡改文件内容、篡改 trusted comment、错误口令、损坏 Base64、不匹配 Key ID）
   - GitHub Actions 自动化 CI（`moon check` + `moon test`）与完整 README 使用文档

## 预期验收产物

- 公开 GitHub 仓库 `https://github.com/ymz-xo/moon_minisign`，保留完整连续的开发 commit 记录与 CI 构建绿标；
- 可直接通过 `moon check`、`moon test`、`moon build` 的纯 MoonBit 模块 `ymz-xo/moon_minisign`；
- 通过 RFC 官方测试向量以及与官方 `minisign` 交叉验证报告的完整测试套件；
- 清晰的中英文 `README.md`、可运行示例程序及 CLI 使用说明。

## 移植与开源合规说明

- **参考规范**：Minisign 文件格式规范与参考实现（https://github.com/jedisct1/minisign，原项目采用 ISC 许可证）
- **本项目许可证**：采用 OSI 认证的 Apache-2.0 许可证
- **MoonBit 化设计**：完全基于 MoonBit 原生类型系统、错误处理（`raise` / `Result`）、`Bytes` 切片与 `moon test` 组织多包结构，不绑定任何 C 动态库或平台特定系统调用，可跨 Native/Wasm/JS 目标直接复用。
