# Lifox Security Reference Libraries

Lifox 的密码学与网络安全参考源码集合，包含 BoringSSL、GmSSL、liboqs、Mbed TLS、OpenSSL 和 wolfSSL。

- 本仓库由 Lifox 主仓库作为 Git 子模块引用。
- 包括 OpenSSL、Mbed TLS 的上游子仓库在内，所需源码均已展开，无需再次递归初始化。
- 上游 URL、固定提交及展开关系见 [UPSTREAMS.md](./UPSTREAMS.md)。
- 各组件保留原有许可证；使用与再分发时请遵循对应目录中的许可文件。

## Kernel and OpenSSL integration

本仓库不再只是参考快照：

- `kernel/lifox_memory.c`：ring0/ring3 多叉树、按持有量与权重进行内存准入、`brk` 折半及可失败 ring0 分配限制；不破坏普通页分配或 `mmap` ABI。
- `kernel/lifox_crypto.c`：每 swap area 临时 AES-256-XTS 密钥、原页/密文反弹页转换和失败关闭；不落盘保存密钥，不支持休眠恢复。
- `openssl-oqs-accel/`：可加载 OpenSSL 3.x/4.x provider，直接以 `AF_ALG` 提供 SHA2-256/SHA2-512，不依赖已废弃的 `afalgeng`；`make test` 对空输入与二进制输入执行已知答案对比。后量子算法仍由 liboqs/oqs-provider 提供。
- `openssl-oqs-accel/build-openssl.sh`：在隔离前缀构建随树 OpenSSL 4.2.0-dev 与 provider，并用该隔离二进制完成测试，不覆盖宿主系统。开发快照不构成上游稳定性或安全认证保证。

内核仅构建 `kernel/` 中的 GPL-2.0-only 适配代码，不直接链接用户态 BoringSSL/OpenSSL/liboqs。上述实现仍需模糊测试、并发压力与独立安全审计，不构成认证或生产保证。
