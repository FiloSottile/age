[English](README.md) | **简体中文**

<p align="center">
    <picture>
        <source media="(prefers-color-scheme: dark)" srcset="https://github.com/FiloSottile/age/blob/main/logo/logo_white.svg">
        <source media="(prefers-color-scheme: light)" srcset="https://github.com/FiloSottile/age/blob/main/logo/logo.svg">
        <img alt="age 标志：罗马圣彼得大教堂穹顶的线框图，配有文字 age, file encryption" width="600" src="https://github.com/FiloSottile/age/blob/main/logo/logo.svg">
    </picture>
</p>

[![Go Reference](https://pkg.go.dev/badge/filippo.io/age.svg)](https://pkg.go.dev/filippo.io/age)
[![Dependencies](https://badges.api.sourcespotter.com/deps?firstparty=filippo.io&package=filippo.io%2Fage)](https://sourcespotter.com/deps/?firstparty=filippo.io&package=filippo.io%2Fage)
[![man page](<https://img.shields.io/badge/age(1)-man%20page-lightgrey>)](https://filippo.io/age/age.1)
[![C2SP specification](https://img.shields.io/badge/%C2%A7%23-specification-blueviolet)](https://age-encryption.org/v1)

age 是一个简单、现代且安全的文件加密工具、文件格式与 Go 语言库。

它的特点是：密钥显式明确、具备后量子安全性、没有任何配置项，并且支持 UNIX 风格的可组合性。

```console
$ age-keygen -o key.txt
Public key: age1pq167[... 1950 more characters ...]
$ tar cvz ~/data | age -r age1pq167[...] > data.tar.gz.age
$ age --decrypt -i key.txt data.tar.gz.age > data.tar.gz
```

📜 格式规范见 [age-encryption.org/v1](https://age-encryption.org/v1)。age 由 [@benjojo](https://github.com/benjojo) 与 [@FiloSottile](https://github.com/FiloSottile) 设计。

🦀 另有一个可互操作的 Rust 实现，见 [github.com/str4d/rage](https://github.com/str4d/rage)。

🌍 [Typage](https://github.com/FiloSottile/typage) 是 TypeScript 实现，可在浏览器、Node.js、Deno 和 Bun 中运行。

🔑 通过 [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey) 插件，支持 YubiKey 等硬件 PIV 令牌。

✨ 更多插件、实现、工具与集成，请查看 [awesome age](https://github.com/FiloSottile/awesome-age) 列表。

💬 作者将其读作 `[aɡe̞]`（发**硬音 *g***，类似 GIF），且名称始终全小写拼写。

## 安装

<table>
    <tr>
        <td>Homebrew（macOS 或 Linux）</td>
        <td>
            <code>brew install age</code>
        </td>
    </tr>
    <tr>
        <td>MacPorts</td>
        <td>
            <code>port install age</code>
        </td>
    </tr>
    <tr>
        <td>Windows</td>
        <td>
            <code>winget install --id FiloSottile.age</code>
        </td>
    </tr>
    <tr>
        <td>Alpine Linux v3.15+</td>
        <td>
            <code>apk add age</code>
        </td>
    </tr>
    <tr>
        <td>Arch Linux</td>
        <td>
            <code>pacman -S age</code>
        </td>
    </tr>
    <tr>
        <td>Debian 12+（Bookworm）</td>
        <td>
            <code>apt install age</code>
        </td>
    </tr>
    <tr>
        <td>Debian 11（Bullseye）</td>
        <td>
            <code>apt install age/bullseye-backports</code>
            （需<a href="https://backports.debian.org/Instructions/#index2h2">启用 backports</a> 才能获得 age v1.0.0+）
        </td>
    </tr>
    <tr>
        <td>Fedora 33+</td>
        <td>
            <code>dnf install age</code>
        </td>
    </tr>
    <tr>
        <td>Gentoo Linux</td>
        <td>
            <code>emerge app-crypt/age</code>
        </td>
    </tr>
    <tr>
        <td>Guix System</td>
        <td>
            <code>guix package -i age</code>
        </td>
    </tr>
    <tr>
        <td>NixOS / Nix</td>
        <td>
            <code>nix-env -i age</code>
        </td>
    </tr>
    <tr>
        <td>openSUSE Tumbleweed</td>
        <td>
            <code>zypper install age</code>
        </td>
    </tr>
    <tr>
        <td>Ubuntu 22.04+</td>
        <td>
            <code>apt install age</code>
        </td>
    </tr>
    <tr>
        <td>Void Linux</td>
        <td>
            <code>xbps-install age</code>
        </td>
    </tr>
    <tr>
        <td>FreeBSD</td>
        <td>
            <code>pkg install age</code>（security/age）
        </td>
    </tr>
    <tr>
        <td>OpenBSD 6.7+</td>
        <td>
            <code>pkg_add age</code>（security/age）
        </td>
    </tr>
    <tr>
        <td>Chocolatey（Windows）</td>
        <td>
            <code>choco install age.portable</code>
        </td>
    </tr>
    <tr>
        <td>Scoop（Windows）</td>
        <td>
            <code>scoop bucket add extras && scoop install age</code>
        </td>
    </tr>
</table>

在 Windows、Linux、macOS 和 FreeBSD 上，你可以使用预编译二进制文件：

- [https://dl.filippo.io/age/latest?for=linux/amd64](https://dl.filippo.io/age/latest?for=linux/amd64)
- [https://dl.filippo.io/age/v1.4.0?for=darwin/arm64](https://dl.filippo.io/age/v1.4.0?for=darwin/arm64)
- ……

如果你下载了预编译二进制文件，可以核验它们的 [Sigsum 证明](./SIGSUM.md)。

如果你的系统安装了[受支持版本的 Go](https://go.dev/dl/)，也可以从源码构建：

```
go install filippo.io/age/cmd/...@latest
```

非常欢迎新加入的打包维护者提供帮助。

## 用法

完整文档请阅读 [age(1) 手册页](https://filippo.io/age/age.1)。

```
Usage:
    age [--encrypt] (-r RECIPIENT | -R PATH)... [--armor] [-o OUTPUT] [INPUT]
    age [--encrypt] --passphrase [--armor] [-o OUTPUT] [INPUT]
    age --decrypt [-i PATH]... [-o OUTPUT] [INPUT]

Options:
    -e, --encrypt               加密输入并写入输出。省略时此为默认操作。
    -d, --decrypt               解密输入并写入输出。
    -o, --output OUTPUT         将结果写入路径 OUTPUT 指定的文件。
    -a, --armor                 加密为 PEM 编码格式。
    -p, --passphrase            使用口令加密。
    -r, --recipient RECIPIENT   加密给指定的接收者 RECIPIENT。可重复使用。
    -R, --recipients-file PATH  加密给 PATH 中列出的接收者。可重复使用。
    -i, --identity PATH         使用 PATH 处的身份（私钥）文件。可重复使用。
    --version                   打印版本号。

INPUT 默认为标准输入，OUTPUT 默认为标准输出。
如果 OUTPUT 文件已存在，将被覆盖。

RECIPIENT 可以是 age-keygen 生成的 age 公钥（"age1..."），
也可以是 SSH 公钥（"ssh-ed25519 AAAA..."、"ssh-rsa AAAA..."）。

接收者文件每行列出一个接收者，可包含多个接收者。空行以及以 "#" 开头的行
会被当作注释忽略。"-" 可用于从标准输入读取接收者列表。

身份文件每行包含一个私钥（"AGE-SECRET-KEY-1..."），可包含多个私钥，
也可以是一个 SSH 密钥。空行以及以 "#" 开头的行会被当作注释忽略。
受口令保护的 age 文件也可以用作身份文件。可以提供多个密钥文件，
其中未被使用的密钥会被忽略。"-" 可用于从标准输入读取身份文件。

当显式指定了 --encrypt 时，-i 也可用于以对称方式加密到某个身份文件，
以替代常规接收者，或与常规接收者同时使用。
```

### 多接收者

通过重复 `-r/--recipient` 选项，可以将文件加密给多个接收者。每一位接收者都能解密该文件。

```
$ age -o example.jpg.age -r age1pq167[...] -r age1pq1e3[...] example.jpg
```

#### 接收者文件

也可以把多个接收者逐行写入一个或多个文件，再通过 `-R/--recipients-file` 选项传入。

```
$ cat recipients.txt
# Alice
age1pq167[... 1950 more characters ...]
# Bob
age1pq1e3[... 1950 more characters ...]
$ age -R recipients.txt example.jpg > example.jpg.age
```

如果 `-R`（或 `-i`）的参数是 `-`，则从标准输入读取该文件。

### 后量子密钥

age v1.3.0 及更高版本内置了对后量子密钥的支持。此外，也可以安装 `age-plugin-pq`
二进制文件并放入 `$PATH`，以便为任何支持插件的 age 版本和实现添加该支持。
接收者开箱即用，而身份则需要使用 `age-plugin-pq -identity` 转换为插件身份。

#### 旧版非后量子密钥

age v1.4.0 会对任何使用旧版非后量子密钥的行为发出警告。未来版本将禁止使用旧版
非后量子密钥进行加密。

age 的职责是让你的文件在遥远的未来依然保持机密。鉴于
[量子密码分析时间线的最新进展](https://words.filippo.io/crqc-timeline/)，
我们认为 age 最初基于 X25519 的密钥已无法胜任这一职责。

**使用旧版密钥加密的文件，未来可能被追溯解密，而且时间可能比我们大多数人预期的更早。**
你需要生成新的后量子密钥，并重新加密那些使用旧版非后量子密钥加密的文件。

如果某个用旧版非后量子密钥加密的文件已经公开，或已被攻击者记录，那么无论现在
是否重新加密，都应当假定其内容未来可能会被泄露。

更多细节见 https://age-encryption.org/pq-warning。

### 口令

使用 `-p/--passphrase` 可以用口令加密文件。默认情况下，age 会自动生成一个安全的口令。
受口令保护的文件在解密时会被自动识别。

```console
$ age -p secrets.txt > secrets.txt.age
Enter passphrase (leave empty to autogenerate a secure one):
Using the autogenerated passphrase "release-response-step-brand-wrap-ankle-pair-unusual-sword-train".
$ age -d secrets.txt.age > secrets.txt
Enter passphrase:
```

### 受口令保护的密钥文件

如果传给 `-i` 的身份文件是一个受口令加密的 age 文件，它会被自动解密。

```console
$ age-keygen | age -p > key.age
Public key: age1pq1cd[... 1950 more characters ...]
Enter passphrase (leave empty to autogenerate a secure one):
Using the autogenerated passphrase "hip-roast-boring-snake-mention-east-wasp-honey-input-actress".
$ age -r age1pq1cd[...] secrets.txt > secrets.txt.age
$ age -d -i key.age secrets.txt.age > secrets.txt
Enter passphrase for identity file "key.age":
```

在大多数场景下并不需要受口令保护的身份文件，因为能访问加密后的身份文件通常也意味着
已经拥有整台系统的访问权限。不过，如果身份文件存放在远端，这种用法会很有帮助。

### SSH 密钥

为方便起见，age 还支持加密到 `ssh-rsa` 和 `ssh-ed25519` 类型的 SSH 公钥，
并使用对应的私钥文件进行解密。（不支持 `ssh-agent`。）

```console
$ age -R ~/.ssh/id_ed25519.pub example.jpg > example.jpg.age
$ age -d -i ~/.ssh/id_ed25519 example.jpg.age > example.jpg
```

请注意，SSH 密钥支持采用了更复杂的密码学机制，并且会在加密文件中嵌入一个公钥标签，
从而使人能够追踪哪些文件是加密给特定公钥的。SSH 密钥也[不具备后量子安全性](https://age-encryption.org/pq-warning)。

#### 加密给 GitHub 用户

结合 SSH 密钥支持与 `-R`，你可以很方便地加密给某个 GitHub 个人资料上列出的 SSH 密钥。

```console
$ curl https://github.com/benjojo.keys | age -R - example.jpg > example.jpg.age
```

请记住，人们可能不会长期保护 SSH 密钥，因为当 SSH 密钥仅用于身份认证时是可以撤销的；
此外，保存在 YubiKey 中的 SSH 密钥无法用于解密文件。

### 检查加密文件

`age-inspect` 命令可以在**不解密**的情况下显示加密文件的元数据，包括接收者类型、
是否使用后量子加密，以及载荷大小。

```console
$ age-inspect secrets.age
secrets.age is an age file, version "age-encryption.org/v1".

This file is encrypted to the following recipient types:
  - "mlkem768x25519"

This file uses post-quantum encryption.

Size breakdown (assuming it decrypts successfully):

    Header                      1627 bytes
    Encryption overhead           32 bytes
    Payload                       42 bytes
                        -------------------
    Total                       1701 bytes

Tip: for machine-readable output, use --json.
```

---

> 本译文基于 [README.md](README.md) 的提交 [611166e](https://github.com/FiloSottile/age/commit/611166e3c832c2853e3bfac326def5ec255fa978)（v1.4.0）翻译，命令、URL、代码与示例输出均按原文保留；如译文与英文原文有出入，以英文原文为准。
