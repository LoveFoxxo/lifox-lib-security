# Lifox Security Reference Libraries

Lifox 的密码学与网络安全参考源码集合，包含 BoringSSL、GmSSL、liboqs、Mbed TLS、OpenSSL 和 wolfSSL。

- 本仓库由 Lifox 主仓库作为 Git 子模块引用。
- 包括 OpenSSL、Mbed TLS 的上游子仓库在内，所需源码均已展开，无需再次递归初始化。
- 上游 URL、固定提交及展开关系见 [UPSTREAMS.md](./UPSTREAMS.md)。
- 各组件保留原有许可证；使用与再分发时请遵循对应目录中的许可文件。

> 这些库用于安全算法和接口参考，不表示已经集成进 Lifox 内核，也不构成安全审计结论。
