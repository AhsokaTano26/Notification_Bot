# CVE回归测试原始记录

获取日期：2026-11-21。保留原始官方JSON，测试不访问网络。上游页面可能更新，本地夹具和文件摘要用于重现本次研判。

| 文件 | 来源 | SHA-256（原始字节） |
| --- | --- | --- |
| CVE-2019-1010022.json | [原始接口](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2019/1010xxx/CVE-2019-1010022.json) | `d93155969ac931b1d31e3996ef43956860bfea9409157ee1f301c80390358824` |
| CVE-2026-99304.json | [原始接口](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/99xxx/CVE-2026-99304.json) | `4bd410a50df3dbbbd1f9ea1db7d7c37fc6b638c2185e2ff9d2f1ab1c272b6008` |
| CVE-2026-99310.json | [原始接口](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/99xxx/CVE-2026-99310.json) | `359599dec744ce374bea96377291daabc666d485bdbe9f859ebad2ef01cde455` |
| nvd-CVE-2019-1010022.json | [原始接口](https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2019-1010022) | `beddfc738cd898b11b54c2c7fa4d2b95c2a003204c05f646f6ca78adc45fab9a` |
| redhat-CVE-2026-99304.json | [原始接口](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-99304.json) | `abd3ca2c43d8e0a3e83f4502b8dc20f58ff02b0f4a98dc1d4c19bfbdc2f6124f` |
| redhat-CVE-2026-99310.json | [原始接口](https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2026-99310.json) | `907d7e2e19f787dfe9fc548dd2cd94afb4aca8c3a89f495f3471eda7924119dd` |

运行时 `record_hash` 对规范化后的原始JSON计算摘要，因此与原始文件字节摘要的定义不同。`TEST-PRODUCT-*` 公告仅由离线回放脚本生成，不是真实厂商公告。
