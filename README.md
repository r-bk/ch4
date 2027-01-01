# ch4 - DNS Client Tool

**ch4** is a DNS Client CLI tool built around [rsdns](https://github.com/r-bk/rsdns).

*ch4's* primary goal is to expose *rsdns's* capabilities in a concise manner.
It can be used as a simple substitute for [dig](https://en.wikipedia.org/wiki/Dig_(command)),
with which it tries to be mostly compatible.

*ch4* by default uses the [tokio](https://github.com/tokio-rs/tokio) async runtime and the
corresponding *rsdns* client. It can be built with all clients and async runtimes supported
by *rsdns* via the same set of features `net-tokio`, `net-smol` and `net-std`.

[![crates.io][crates-badge]][crates-url]

[crates-badge]: https://img.shields.io/crates/v/ch4.svg
[crates-url]: https://crates.io/crates/ch4

## Features

1. Built on Linux and Windows
2. Auto-detection of operating system's default nameserver


## Supported RFCs
- *rsdns* [supported RFCs](https://github.com/r-bk/rsdns#supported-rfcs)
- [RFC 3597] - text representation of unknown record types

[RFC 3597]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5


## Documentation

- [Installation](docs/INSTALL.md): how to build and install ch4 with cargo
- [Options](docs/OPTIONS.md): every option of ch4, with the RFC that it follows


## Examples

The nameserver is given with the `@` prefix, by address or by name.

```shell
ch4 @ns1.isc.org isc.org
```
```text
; <<>> ch4 0.27.0 git:9475b5abab <<>> @ns1.isc.org isc.org
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 21109
;; flags: qr aa rd; QUERY: 1, ANSWER: 4, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
; COOKIE: 5474448f283d65f5010000006b381cde15c4f5bdec7d3171 (good)
;; QUESTION SECTION:
;isc.org.                      IN     A      

;; ANSWER SECTION:
isc.org.                300    IN     A      151.101.67.42
isc.org.                300    IN     A      151.101.131.42
isc.org.                300    IN     A      151.101.195.42
isc.org.                300    IN     A      151.101.3.42

;; Query time: 206.514565ms
;; SERVER: 149.20.2.26:53
;; WHEN: Fri, 1 Jan 2027 21:38:38 +0000
;; MSG SIZE rcvd: 128
```

With `+short`, only the record data prints, one record on a line.

```shell
ch4 @1.1.1.1 +short MX isc.org
```
```text
5 mx.pao1.isc.org.
10 mx.ams1.isc.org.
```

When no nameserver is given, ch4 queries the first nameserver of the
operating system. `--list-nameservers` lists them.

```shell
ch4 --list-nameservers
```
```text
8.8.8.8
208.67.222.222
8.26.56.26
```

`--info` prints how ch4 was built.

```shell
ch4 --info
```
```text
build time:          Fri, 1 Jan 2027 17:43:20 +0000
ch4 semver:          0.27.0
rsdns semver:        0.35.0
git hash:            9475b5abab5613b05f491ab17eedc8840461de9f
compiler:            /home/runner/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/rustc
rustc:               rustc 1.101.0 (4fe83d837 2026-12-22)
cargo features:      default, net-tokio, tokio
cargo profile:       debug
cargo target:        x86_64-unknown-linux-gnu
endianness:          little
pointer width:       64
build system name:   Ubuntu
build os version:    Linux (Ubuntu 26.04)
build cpu vendor:    AuthenticAMD
build cpu brand:     AMD EPYC 9V45 96-Core Processor
```


## Changelog

The changelog is maintained in [CHANGELOG.md](CHANGELOG.md)


## License

Licensed under either of

* Apache License, Version 2.0
  ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
* MIT license
  ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.


## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
