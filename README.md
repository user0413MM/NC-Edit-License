# NC Edit License · V1.3

Windows 签发管理器和 Debian 12 amd64 离线激活客户端的源码。支持硬盘和第一网口组合指纹的标准模式、兼容模式，以及永久许可的 Ed25519 签发与验签。软件为特定工控机配置，第一网口固定为 0000:01:00.0，不探测第二网口。

## 目录

- owner/nc_license.py：Windows 管理器、签发逻辑和客户端模板源码。
- owner/linux-client.tpl：打包管理器使用的独立客户端模板。
- owner/runtime.zip：供 Debian 12 系统 CPython 3.11 使用的离线依赖（cryptography、cffi、pycparser，许可文件随包提供）。管理器会验证其 SHA-256。
- NC-Edit-Issuer.spec、requirements-build.txt：Windows 构建配置和固定依赖版本。

## 在 Windows 上开发

使用带 tkinter 的 CPython 3.11 x64，在仓库根目录执行：

    py -3.11 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements-build.txt
    .\.venv\Scripts\python.exe -B owner\nc_license.py --self-test
    .\.venv\Scripts\python.exe -B owner\nc_license.py

构建图形界面签发程序：

    .\.venv\Scripts\python.exe -m PyInstaller --clean --noconfirm NC-Edit-Issuer.spec

## 离线验证流程

只在自己的独立开发环境中初始化新密钥，保管好口令和离线备份。已有签发环境不要重新初始化。用管理器生成仅含对应公钥的 NC-Activate.pyz，转到 Debian 12 上用普通账号执行：

    /usr/bin/python3 -I -B NC-Activate.pyz request
    /usr/bin/python3 -I -B NC-Activate.pyz activate --file /path/to/your.lic
    /usr/bin/python3 -I -B NC-Activate.pyz check

申请码交回同一签发方，取得本机许可后再执行激活与检查。客户端模板和管理器内嵌源码需保持同步；修改模板后应检查相关完整性摘要。

本仓库不包含 NC EDIT 主程序、生产签发密钥、客户资料、机器码、签发记录或有效授权。自行生成的密钥只能用于配套的独立客户端，不能为既有正式客户端签发有效许可。请勿把密钥、申请码、数据库或许可文件上传到仓库、Issue 或日志。
