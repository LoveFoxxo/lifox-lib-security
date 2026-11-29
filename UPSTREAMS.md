# 上游来源与版本

本仓库是参考源码的扁平化快照。下表记录制作快照时各上游仓库的提交；所有组件保留原许可证。

| 路径 | 上游仓库 | 提交 |
| --- | --- | --- |
| `boringssl` | https://github.com/google/boringssl.git | `a003590712db258f80de823b660ee788589c98cf` |
| `GmSSL` | https://github.com/guanzhi/GmSSL.git | `24ae482701a7b124826c382fffc55c19f76d475d` |
| `liboqs` | https://github.com/open-quantum-safe/liboqs.git | `3ad27a398f00c7066585aca4c5d2f210991f119b` |
| `mbedtls` | https://github.com/Mbed-TLS/mbedtls.git | `ae4c2b2532fee699f4b2d24011b87fc275e5f2de` |
| `openssl` | https://github.com/openssl/openssl.git | `2c112b259312115ff6a880cf6a3cf47acc7f8b8d` |
| `wolfssl` | https://github.com/wolfSSL/wolfssl.git | `8d2d1d57fa46a50209dd014ff9cc310ff91a2437` |

## 已展开的上游子仓库

以下子仓库内容已经作为普通源码纳入快照，无需再次递归初始化。

| 路径 | 上游仓库 | 提交 |
| --- | --- | --- |
| `mbedtls/framework` | https://github.com/Mbed-TLS/mbedtls-framework | `ced31491c5ec907a6be533512f19dc1779230ac1` |
| `mbedtls/tf-psa-crypto` | https://github.com/Mbed-TLS/TF-PSA-Crypto.git | `146811368f4f4bc754964def303b5775ab5eed42` |
| `openssl/cloudflare-quiche` | https://github.com/cloudflare/quiche | `7ab6a55cfe471267d61e4d28ba43d41defcd87e0` |
| `openssl/crypto-auditing` | https://github.com/latchset/crypto-auditing.git | `e9004d563608b44bff8052cba0f7c76b5175570a` |
| `openssl/fuzz/corpora` | https://github.com/openssl/fuzz-corpora | `9f780c2b4b8e96cdcf17792f3d6ade354cccb04a` |
| `openssl/gost-engine` | https://github.com/gost-engine/engine | `74b1f4fddbc2d6de969815b1992ddc1ae7c643fe` |
| `openssl/krb5` | https://github.com/krb5/krb5 | `f5bee90a501da6c351b3db46c1ae837b033a714c` |
| `openssl/oqs-provider` | https://github.com/open-quantum-safe/oqs-provider.git | `c5fb439e4ffd947f24c139232fb04fd71fe3c29e` |
| `openssl/pkcs11-provider` | https://github.com/latchset/pkcs11-provider.git | `b55b94344af87a058fd84d6e15390760a5585b1d` |
| `openssl/pyca-cryptography` | https://github.com/pyca/cryptography.git | `e83bbe58e373536636baaa7c33a64a6e8f04c953` |
| `openssl/python-ecdsa` | https://github.com/tlsfuzzer/python-ecdsa | `4096fa01715929e08b97e73f3173aee9d57f2a3f` |
| `openssl/tlsfuzzer` | https://github.com/tlsfuzzer/tlsfuzzer | `61f45d9701294fd87ef92d2a7e3dfb076653a562` |
| `openssl/tlslite-ng` | https://github.com/tlsfuzzer/tlslite-ng | `77ef321dde1a9e6bcf94d73c80f8789a770d8031` |
| `openssl/wycheproof` | https://github.com/google/wycheproof | `3fa63dd0344abb611f1fb1d77e119938603ea230` |
