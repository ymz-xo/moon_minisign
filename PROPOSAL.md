# moon_minisign 项目申报书

## 1. 项目名称
`moon_minisign` — 纯 MoonBit 实现的 Minisign 文件数字签名与验证基础库及 CLI 工具

## 2. 项目简介
`moon_minisign` 是面向 MoonBit 生态、零外部 C 运行时依赖的 Minisign 数字签名与验证实现。项目完整实现 `Ed25519`、`BLAKE2b`、`scrypt` 等密码学原语及 `.pub` / `.key` / `.minisig` 文件格式规范，支持跨 `wasm` / `wasm-gc` / `js` / `native` 多后端运行，并与官方 `jedisct1/minisign 0.12` 保持字节级双向兼容。

## 3. 项目方向与通用性说明
- **项目方向**：基础软件安全设施 / 开源软件分发签名验证通用库。
- **通用性**：软件供应链防篡改校验是包管理器、CI/CD 发布流水线、边缘固件与桌面更新器的共性需求。相比传统 GPG，Minisign 格式极简、密钥短小且支持可信注释（trusted comment）和 BLAKE2b 预哈希大文件校验；目前 `mooncakes.io` 尚无同类 Minisign 生态包，本项目可作为纯 MoonBit 依赖库被任意下游项目直接复用。

## 4. 预期使用场景（3 个完整场景）
1. **开源工具与包分发防篡改校验**：发行方在 CI 流水线中使用 `moon_minisign` 或官方 `minisign` 为发布压缩包生成 `.minisig` 签名并写入版本号与时间戳到 trusted comment；客户端下载后使用 `verify_with_base64_pk` 或 `PrehashVerifier` 流式分块校验文件完整性，防止镜像源或传输链路被投毒。
2. **多维护者/密钥轮换场景下的可信校验**：开源组织存在多位发布维护者或需要定期轮换签名密钥时，通过 `verify_with_keyring` 传入受信公钥列表自动按 8 字节 Key ID 匹配并验签，同时通过 `SecretKey::reencrypt` 在不更换底层密钥对的前提下安全轮换私钥口令。
3. **浏览器 Wasm / Node.js 跨平台零依赖验签**：借助 MoonBit 编译至 `wasm`/`wasm-gc`/`js` 的特性，无需安装 `libsodium` 或本地 C 工具链，即可在前端 Web 应用、边缘 Worker 或跨平台脚本中直接解析 `.pub`/`.minisig` 并验证任意二进制文件签名。

## 5. 拟实现的核心功能
- 纯 MoonBit 密码学底层：严格 RFC 4648 Base64、RFC 7693 BLAKE2b（流式/一次性）、FIPS 180-4 SHA-512 & RFC 8032 Ed25519（含规范标量 `S < L` 防延展检查）、FIPS 180-4 SHA-256 & RFC 7914 scrypt（含 libsodium `pickparams` 参数映射）。
- 完整 Minisign 格式编解码与操作：`.pub` 公钥、加密（`Sc`+`B2`）与无加密（`-W`）`.key` 私钥、Prehashed（`ED`）与 Legacy（`Ed`）`.minisig` 签名、大文件流式分块签名/验签（`PrehashSigner`/`PrehashVerifier`）、多公钥环验签（`verify_with_keyring`）与口令轮换（`reencrypt`）。
- 跨平台 CLI（`generate`、`sign`、`verify`、`inspect-pub`、`inspect-sig`）、RFC 向量单测、官方 `minisign 0.12` 字节级双向差分测试与多平台 GitHub Actions CI。

## 6. 项目来源与开源合规说明
- **项目性质**：协议规范移植与部分上游算法转译实现。
- **上游参考与许可合规**：
  - `jedisct1/minisign`（https://github.com/jedisct1/minisign ，Copyright (c) 2015-2026 Frank Denis，ISC License）：遵循其文件格式与验签语义并做字节级差分互验。
  - `jedisct1/libsodium`（https://github.com/jedisct1/libsodium ，Copyright (c) 2013-2026 Frank Denis，ISC License）：`internal/scrypt/scrypt.mbt` 中的 `libsodium_pickparams` 转译自 `pwhash_scryptsalsa208sha256.c`，已在源码注释及根目录 `THIRD_PARTY_NOTICES` 完整随附 Frank Denis 版权及 ISC 许可声明。
  - `TweetNaCl`（https://tweetnacl.cr.yp.to/ ，Public Domain）：`internal/ed25519/ed25519.mbt` 的 16-limb `GF(2^255-19)` 域运算与标量约简参考自 TweetNaCl，并在其基础上补齐 RFC 8032 规范性检查。
- **本项目自有代码许可证**：Apache-2.0 License（见根目录 `LICENSE`）。

## 7. GitHub 仓库链接
- 仓库地址：https://github.com/ymz-xo/moon_minisign （包含 12+ 条按功能模块递进的有效 commits 与跨平台 CI 配置）
