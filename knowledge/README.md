# knowledge/

本目录包含 Parallax 运行时所需的通用词表与提示词资产：

- `wordlists/common-paths.txt`、`wordlists/hot-ops.txt`：通用路径枚举词表。
- `derived/`：装配后的系统提示词分块与通用载荷阶梯配置。

如需离线构建 `kb/kb.sqlite`、`kb/cve.sqlite` 或向量索引，可自行准备公开数据源（如 MITRE ATT&CK、OWASP WSTG、PayloadsAllTheThings）后运行 `kb/` 下的构建脚本，并通过 `PARALLAX_KB_DIR` 指定离线库目录。
