# ch4 - DNS Client Tool

[![crates.io][crates-badge]][crates-url]
[![CI][ci-badge]][ci-url]
[![MSRV][msrv-badge]][crates-url]
[![license][license-badge]](#license)

[crates-badge]: https://img.shields.io/crates/v/ch4.svg
[crates-url]: https://crates.io/crates/ch4
[ci-badge]: https://github.com/r-bk/ch4/actions/workflows/ci.yml/badge.svg
[ci-url]: https://github.com/r-bk/ch4/actions/workflows/ci.yml
[msrv-badge]: https://img.shields.io/crates/msrv/ch4
[license-badge]: https://img.shields.io/crates/l/ch4

**ch4** is a DNS client for the command line in the spirit of
[dig](https://en.wikipedia.org/wiki/Dig_(command)), built on
[rsdns](https://github.com/r-bk/rsdns). Its goal is to expose the capabilities
of *rsdns* in a concise manner, and it prints responses as *dig* does.


## Features

- Prints responses as *dig* does, with the same record data and escapes, for
  more than 80 record types, and any other type in the generic format of
  [RFC 3597]. The CI compares the output with that of *dig*.
- Sends DNS cookies by default, and takes no response that carries another
  client cookie than the one it sent.
- Sends the EDNS options NSID, client subnet, EXPIRE and TCP keepalive, and
  any other option by its code. Prints the EDNS options of a response,
  Extended DNS Errors included.
- Sets the RD, AD, CD, DO and CO flags of the query.
- Queries over UDP with TCP after a truncated response, over TCP alone or over
  UDP alone.
- Queries the first nameserver of the operating system when none is given.
- Queries several names in one run.
- Prints the record data alone with `+short`, or the response as a Rust array
  with `+rust`.
- Saves responses to a file with `--save`, and prints them again with
  `--read`.
- Builds with tokio, smol or the blocking sockets of std.
- Runs on Linux and Windows, where the CI tests it.


## Supported RFCs
- *rsdns* [supported RFCs](https://github.com/r-bk/rsdns#supported-rfcs)
- [RFC 3597] - text representation of unknown record types

[RFC 3597]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5


## Documentation

- [Installation](docs/INSTALL.md): how to build and install ch4 with cargo
- [Options](docs/OPTIONS.md): every option of ch4, with the RFC that it follows
- [Differences from dig](docs/DIFFERENCES.md): what ch4 does otherwise than *dig*


## Quick start

```shell
ch4 example.com                        # the A records, from the nameserver of the OS
ch4 @1.1.1.1 +short MX isc.org         # the MX records from 1.1.1.1, data alone
ch4 @ns1.isc.org +norec SOA isc.org    # the SOA record from an authoritative server
ch4 +dnssec +tcp DNSKEY isc.org        # the keys and their signatures, over TCP
ch4 @ns1.isc.org version.bind TXT CH   # a query of class CH
ch4 @9.9.9.9 +nsid example.com         # the identifier of the server, too
ch4 --save isc.json isc.org            # save the response to a file
ch4 --read isc.json +rust              # print it again as a Rust array
```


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

[AGENTS.md](AGENTS.md) holds the rules of the repository for people and
agents alike: the checks to run before pushing, the style of the code and of
the commit messages, and how pull requests land.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
