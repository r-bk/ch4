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


## Installation

```shell
cargo install ch4
```

*ch4* currently doesn't provide pre-built binaries.
See [rustrup.rs](https://rustup.rs) for installation of cargo and the Rust toolchain.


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
operating system.


## Options

*ch4's* options follow the features exposed by *rsdns*.
The detailed list of options is shown via `--help` flag.

```shell
ch4 --help
```
```text
DNS Client

Usage: ch4 [OPTIONS] [POSITIONAL]...

Arguments:
  [POSITIONAL]...
          Positional arguments ...
          
          Positional arguments may be specified without any particular order.
          Arguments specified later take precedence.
          Arguments that are not recognized as special are treated as names
          to be queried.
          
          
          @<nameserver> - specifies the nameserver, by IP address or by name.
                          A name is resolved by the resolver of the OS, and
                          the first of its addresses is used.
                          If not specified, the first nameserver from OS
                          configuration is used.
          
          <qtype>       - query type (A, AAAA, NS ...).
                          An argument matching any of the supported query types
                          is considered as query type. Trailing dot can be
                          used to disambiguate a query name (A.).
          
          <qclass>      - query class (IN, CH, HS ...). IN is used by default.
                          An argument matching IN, CH, CHAOS, HS, HESIOD, NONE,
                          RESERVED0 or CLASS<n> is considered as query class.
                          ANY is considered as query type.
                          Trailing dot can be used to disambiguate a query
                          name (CH.).
          
          +udp          - sets the Udp protocol strategy. UDP is used by default.
                          Truncated responses are retried using TCP.
          
          +tcp          - sets the Tcp protocol strategy.
                          Only TCP is used for all queries.
          
          +notcp        - sets NoTcp protocol strategy. Only UDP is used.
                          Truncated queries are returned as is, without retry.
          
          +[no]rec      - enables (disables) recursive query.
                          Queries are recursive by default.
          
          +[no]adflag   - sets (clears) the AD flag in the query.
                          The flag is set by default.
          
          +[no]cdflag   - sets (clears) the CD flag in the query.
                          The flag is clear by default.
          
          +[no]dnssec   - sets (clears) the DO flag in the query, which asks
                          for the DNSSEC records of the answer.
                          Enables EDNS. The flag is clear by default.
          
          +[no]coflag   - sets (clears) the CO flag in the query, which asks
                          a server with compact denial for NXDOMAIN rather
                          than NOERROR when +dnssec is set.
                          Takes no effect without EDNS.
                          The flag is clear by default.
          
          +[no]short    - enables (disables) short output.
                          When enabled, only record data is printed,
                          one record on a line.
          
          +bufsize=#    - sets the EDNS0 max udp payload size [512, 65535].
                          [default: 1232]
          
          +[no]edns[=#] - enables/disables EDNS0.
                          Optionally, sets the EDNS version [0, 255].
                          By default, EDNS is enabled with version 0.
          
          +[no]nsid     - asks (does not ask) the server for its identifier
                          with the NSID option. Enables EDNS.
          
          +[no]subnet=addr[/#]
                        - sends (does not send) the edns-client-subnet option
                          with the address and the source prefix length, which
                          is the length of the address by default. 0 stands
                          for 0.0.0.0/0. Enables EDNS.
          
          +[no]expire   - asks (does not ask) the server for the expire timer
                          of the zone with the EXPIRE option.
          
          +[no]keepalive
                        - asks (does not ask) the server how long it keeps an
                          idle TCP connection open, with the edns-tcp-keepalive
                          option. Needs +tcp.
          
          +[no]cookie   - sends and checks (does not send) DNS cookies.
                          Enables EDNS. Cookies are sent by default.
          
          +ednsopt=#[:hex]
                        - sends the EDNS option of the code, with the data in
                          hex, empty by default. May be repeated.
          
          +noednsopt    - sends none of the options of +ednsopt.
          
          +[no]rust     - enables (disables) rust output.
                          When enabled, prints the response as a Rust array.
          
          +[no]gen      - forces generic output (RFC 3597 s. 5) on all record
                          types. By default, only unknown record types are
                          formatted this way.

Options:
  -p, --port <PORT>
          [default: 53]

  -l, --query-lifetime <QUERY_LIFETIME>
          query lifetime (in msec).
          
          [default: 10000]

  -t, --query-timeout <QUERY_TIMEOUT>
          query timeout (in msec). Use 0 to disable.
          
          [default: 2000]

      --info
          Prints build information

      --list-nameservers
          Lists system nameservers

  -s, --save <SAVE_PATH>
          save responses to file

  -r, --read <READ_PATH>
          read responses from file

  -h, --help
          Print help (see a summary with '-h')

  -V, --version
          Print version

```

The list of operating system configured nameservers is shown via the `--list-nameservers` flag.

```shell
ch4 --list-nameservers
```
```text
8.8.8.8
208.67.222.222
8.26.56.26
```

Build information is shown via `--info` flag.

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
