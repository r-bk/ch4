<!-- markdownlint-configure-file { "MD024": { "siblings_only": true } } -->

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.27.1] - 2027-01-02

### Fixed

- exit with status 0 when the reader of the output exits early, as in
  `ch4 isc.org example.com | head -1`. ch4 still sends every query, as *dig*
  does, and writes the file of `--save`. Until now ch4 panicked and wrote no
  file. A write of the output that fails otherwise, such as to a full disk,
  ends ch4 with an error.
- write the file of `--save` when the responses come from `--read`, as in
  `ch4 --read old.json --save new.json`, and show both files in the header of
  each response. Until now ch4 wrote no file and showed `--save` alone.
- fail with `the file holds a message that is not base64` when a message in
  the file of `--read` does not decode. Until now ch4 took it as an empty
  message, and failed with `buffer end reached unexpectedly` or, with `+rust`,
  printed an empty array.
- print the records of the type that each response was saved with, in
  `ch4 --read old.json +short`. Until now ch4 looked for records of the type
  on the command line, A by default, and failed on a response to another
  type. A saved response to ANY fails, as `ch4 +short ANY` does.
- escape the bytes outside printable ASCII in the query name of a saved
  response, in `ch4 --read old.json +rust`. Until now a file could put a line
  break or a terminal control sequence in the output.

## [0.27.0] - 2027-01-01

### Added

- print the EDNS options of a response in the OPT pseudosection, one on a
  line, e.g. `; Extended DNS Error: 18 (Prohibited)`. ch4 prints them as
  *dig* does, with these differences:
  - ch4 names the options and the Extended DNS Error codes as the IANA
    registry does, e.g. `Extended DNS Error` and `edns-client-subnet` where
    *dig* prints `EDE` and `CLIENT-SUBNET`.
  - ch4 prints the data of `edns-key-tag` and of the options 16 and 17 in hex,
    which *dig* prints as numbers.
  - ch4 prints every byte of the text of an Extended DNS Error outside
    printable ASCII as a dot, where *dig* prints the bytes above 127 as they
    are when the text is UTF-8.
- add the options `+[no]nsid`, `+[no]subnet=addr[/#]`, `+[no]expire`,
  `+[no]keepalive`, `+[no]cookie`, `+ednsopt=#[:hex]` and `+noednsopt`, which
  send EDNS options and DNS cookies as *dig* does, e.g. `ch4 +nsid +cookie
  example.com`, with these differences:
  - `+keepalive` needs `+tcp`, where *dig* sends the option over UDP too.
  - `+subnet` fails on a prefix length longer than the address, which *dig*
    cuts to the length of the address.
  - `+ednsopt` takes the option code as a number alone, fails on the option
    10 without `+nocookie`, and on the option 11 without `+tcp`.
  - ch4 takes no response with another client cookie than the one it sent,
    nor one with a malformed COOKIE option, and the query fails, over UDP
    once it times out. *dig* prints the first with `(bad)`, and either prints
    the second with a warning or refuses it.

### Changed

- upgrade to `rsdns v0.35.0`
- fail on a response with more than one `OPT` record, or whose EDNS options
  end past the data of its `OPT` record, but with `+short` and `+rust`. Until
  now ch4 printed such a response.
- send DNS cookies by default, as *dig* does. `+nocookie` sends none. Until
  now ch4 sent no cookie.
- send 1232 as the EDNS UDP payload size by default, as *dig* does.
  `+bufsize=4096` sends the earlier size. Until now ch4 sent 4096. A response
  of more than 1232 octets comes truncated over UDP, and ch4 repeats the query
  over TCP unless `+notcp` is given.
- print the names of the response codes 6 to 11 and 17 to 23 in the status of
  a response, e.g. `status: NOTAUTH`. Until now ch4 printed `RCODE<n>`, e.g.
  `status: RCODE9`. *dig* prints the same names, but for 11, which it prints
  as `RESERVED11`, and 17 to 22, which it prints as `?17` to `?22`.

## [0.26.0] - 2026-12-31

### Changed

- upgrade to `rsdns v0.33.0`
- print each character-string of a `TXT`, `SPF`, `NINFO` or `AVC` record in
  quotes of its own, as *dig* does, e.g. `"v=spf1 " "-all"`. Until now ch4
  joined them into one string, e.g. `"v=spf1 -all"`.
- fail on a response with a `TXT`, `SPF`, `NINFO` or `AVC` record without a
  character-string, a `DS`, `CDS`, `DLV` or `TA` record whose digest has another
  length than its digest type fixes, such as a SHA-256 digest of other than 32
  octets, or an `SSHFP` record without a fingerprint or whose fingerprint has
  another length than its fingerprint type fixes. Until now ch4 printed these
  records, as `+gen` still does.

## [0.25.0] - 2026-12-30

### Added

- print `RP`, `LOC`, `CERT`, `DNAME`, `IPSECKEY`, `DHCID`, `SMIMEA`,
  `OPENPGPKEY`, `URI`, `AFSDB`, `NSAP`, `KEY`, `PX`, `GPOS`, `KX`, `APL`,
  `CSYNC`, `ZONEMD`, `HIP`, `DSYNC`, `NID`, `L32`, `L64`, `LP`, `EUI48`, `EUI64`
  and `RESINFO` records as *dig* does, also with `+short`.
- print `X25`, `ISDN`, `NINFO`, `AVC`, `WALLET`, `RT`, `NSAP-PTR`, `TALINK`,
  `SIG`, `NXT`, `DLV`, `TA`, `RKEY`, `A6`, `AMTRELAY`, `EID`, `NIMLOC`, `ATMA`,
  `HHIT`, `BRID`, `SINK` and `DOA` records as *dig* does, also with `+short`.
  The strings of a `NINFO` or `AVC` record print as one string, as those of a
  `TXT` record.
- query a class other than `IN`, named on the command line as *dig* names it,
  e.g. `ch4 version.bind TXT CH`. `+rust` names the class in the comment above
  the array. `+short` fails on a query of class `ANY` or `NONE`, while *dig*
  prints the records of any class.
- name the nameserver by a host name, e.g. `ch4 @ns1.example.com example.com`,
  as with *dig*. ch4 resolves the name with the resolver of the OS and queries
  the first of its addresses, where *dig* tries each address in turn. An IPv6
  address may carry a zone, e.g. `@fe80::1%eth0`. An IPv4 address in a short
  form, e.g. `@8.8.8`, or with a leading zero, e.g. `@192.168.001.010`, is read
  as the resolver of the OS reads it. On Linux, as with *dig*, `@8.8.8` queries
  `8.8.0.8`, and a leading zero makes a number octal, so `@192.168.001.010`
  queries `192.168.1.8`. Windows refuses `@8.8.8`.

### Changed

- upgrade to `rsdns v0.32.0`
- read `rp`, `loc`, `cert`, `dname`, `ipseckey`, `dhcid`, `smimea`,
  `openpgpkey`, `uri`, `afsdb`, `nsap`, `key`, `px`, `gpos`, `kx`, `apl`,
  `csync`, `zonemd`, `hip`, `dsync`, `nid`, `l32`, `l64`, `lp`, `eui48`, `eui64`
  and `resinfo` as query types, as dig does. Until now they were read as query
  names. A query name of one of them needs a trailing dot, e.g. `ch4 key.`.
- refuse `nxname`, `tkey`, `tsig` and `ixfr` as query types, as `axfr`. Until
  now they were read as query names. A query name of one of them needs a
  trailing dot too, e.g. `ch4 tsig.`.
- print the `RP`, `LOC`, `CERT`, `DNAME`, `IPSECKEY`, `DHCID`, `SMIMEA`,
  `OPENPGPKEY`, `URI`, `AFSDB`, `NSAP`, `KEY`, `PX`, `GPOS`, `KX`, `APL`,
  `CSYNC`, `ZONEMD`, `HIP`, `DSYNC`, `NID`, `L32`, `L64`, `LP`, `EUI48`, `EUI64`
  and `RESINFO` types by name, such as `RP` instead of `TYPE17`. Files written
  by `--save` name these types too, and older versions of ch4 read no query type
  from them.
- fail on a response with a malformed record of a type that ch4 now prints as
  dig does, such as an `RP` record that ends in the middle of a name. Until now
  ch4 printed its data in the generic form, as `+gen` still does.
- print `MD`, `MF`, `MB`, `MG`, `MR`, `MINFO`, `NULL` and `WKS` records as *dig*
  does. Until now `+short` printed `OBSOLETE RTYPE` for them, and the other
  output printed their data in the generic form. `NULL` records keep the generic
  form, now in uppercase hex with a space after every 56 digits.
- print the `NXNAME` type in the bitmap of an `NSEC` or `NSEC3` record by name,
  although dig 9.20 prints `TYPE128`.
- read `x25`, `isdn`, `rt`, `nsap-ptr`, `sig`, `nxt`, `a6`, `amtrelay`, `hhit`,
  `brid`, `dlv`, `eid`, `nimloc`, `atma`, `sink`, `ninfo`, `rkey`, `talink`,
  `avc`, `doa`, `wallet`, `ta`, `uinfo`, `uid`, `gid` and `unspec` as query
  types, as dig does. Until now they were read as query names. A query name of
  one of them needs a trailing dot, e.g. `ch4 ta.`.
- print the `X25`, `ISDN`, `RT`, `NSAP-PTR`, `SIG`, `NXT`, `A6`, `AMTRELAY`,
  `HHIT`, `BRID`, `DLV`, `EID`, `NIMLOC`, `ATMA`, `SINK`, `NINFO`, `RKEY`,
  `TALINK`, `AVC`, `DOA`, `WALLET`, `TA`, `UINFO`, `UID`, `GID` and `UNSPEC`
  types by name, such as `SIG` instead of `TYPE24`. Files written by `--save`
  name these types too, and older versions of ch4 read no query type from them.
- print class 2 as `CLASS2` instead of `CS`, and class 254 as `NONE` instead of
  `CLASS254`, as dig does.
- read `in`, `ch`, `chaos`, `hs`, `hesiod`, `none`, `reserved0` and `class<n>`
  as query classes, in any case, as dig does. Until now they were read as query
  names. A query name of one of them needs a trailing dot, e.g. `ch4 ch.`.
  `any` stays a query type.
- print class 0 as `RESERVED0`, as dig does. Until now ch4 printed it as
  `CLASS0`.
- print the data of `AAAA`, `APL`, `DHCID`, `HTTPS`, `KX`, `NSAP`, `PX`, `SRV`,
  `SVCB` and `WKS` records of a class other than `IN`, and of `A` records of a
  class other than `IN` and `HS`, in the generic form, as dig does but for `A`
  records of class `CH`, whose name and Chaosnet address dig prints. Until now
  ch4 printed them as in class `IN`, and an `A` record of class `CH` as a wrong
  address. `+short` fails on them.

## [0.24.0] - 2026-12-28

### Added

- print `DS`, `SSHFP`, `TLSA`, `NAPTR`, `SVCB`, `HTTPS`, `DNSKEY`, `CDNSKEY`,
  `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM` and `CDS` records as *dig* does, also
  with `+short`.
- `+[no]adflag`, `+[no]cdflag`, `+[no]dnssec` and `+[no]coflag` set or clear
  the AD, CD, DO and CO flags in the query, as in dig. `+dnssec` asks for the
  DNSSEC records of the answer, such as its `RRSIG` records, and enables EDNS
  even with `+noedns`. Unlike dig, `+short` prints no `RRSIG` records. With
  `+dnssec`, a server with compact denial of existence answers a name that
  does not exist with `NOERROR`, and `+coflag` asks it for `NXDOMAIN`.
  `+coflag` takes no effect without EDNS.

### Changed

- upgrade to `rsdns v0.30.1`
- set the AD flag in queries by default, as dig does, so that a validating
  resolver tells in its response whether it validated the answer. Use
  `+noadflag` to clear it.
- read `ds`, `sshfp`, `tlsa`, `naptr`, `svcb`, `https`, `dnskey`, `rrsig`,
  `nsec`, `nsec3`, `nsec3param`, `cds` and `cdnskey` as query types, as dig
  does. Until now they were read as query names. A query name of one of them
  needs a trailing dot, e.g. `ch4 ds.`.
- print the `DS`, `SSHFP`, `TLSA`, `NAPTR`, `SVCB`, `HTTPS`, `DNSKEY`, `RRSIG`,
  `NSEC`, `NSEC3`, `NSEC3PARAM`, `CDS` and `CDNSKEY` types by name, such as
  `HTTPS` instead of `TYPE65`. Files written by `--save` name these types too,
  and older versions of ch4 read no query type from them.
- fail on a response with a malformed record of these types, such as a
  `DNSKEY` record without a public key. Until now ch4 printed its data in the
  generic form, as `+gen` still does.

### Fixed

- print the `ad` and `cd` flags of the response header and the `co` flag of
  the `OPT` record, as dig does. Until now ch4 left them out.
- print the DO flag of the `OPT` record as `do`, as dig does, rather than `d0`.
- print a response without a question, such as the `FORMERR` that
  systemd-resolved sends to an `RRSIG` query, as dig does. Until now ch4 waited
  until the query timed out, or with `+tcp` failed with
  `unexpected questions count`. Over UDP, ch4 still waits until the query times
  out on such a response unless it reports `FORMERR` or `NOTIMP`. `+short`
  still fails on such a response.

## [0.23.1] - 2026-12-26

### Changed

- upgrade to `tighterror v0.1.3`
- upgrade to `rsdns v0.28.0`

### Fixed

- print `response does not answer the query` and exit with 1 for a TCP
  response whose ID or question differs from the query, that is a query
  itself, that has more than one question, or that cannot be read that far.
  Until now such a response was printed or failed with another error.
- skip a UDP datagram that has the ID and the question of the query but is a
  query itself, e.g. the query sent back, and wait for the answer.
- with `+short`, fail when a CNAME record that it follows has data shorter or
  longer than its name, e.g. with `cursor window error`. Until now `+short`
  followed such a record.
- with the `net-std` feature, resend a UDP query whose timeout ends while a
  datagram for another query arrives, rather than fail with
  `invalid input parameter`.

## [0.23.0] - 2026-12-26

### Changed

- bump the MSRV to `v1.95.0`
- upgrade to `rsdns v0.27.0`
- print the text of a network error, e.g. `connection refused`, instead of
  `io error` followed by `Caused by:` and the error of the operating system.
  A network error no longer shows the OS error code, and one that the Rust
  standard library does not categorize prints only `other error`. With
  `--bind-device`, an interface that does not exist prints
  `failed to bind the socket to the interface`.
- no longer show the value that caused an error in a query name or in a
  response, e.g. the length of a label that is too long.
- replace the `anyhow` dependency with `tighterror`
- print a fixed text for an error of a file, e.g. `entity not found`
  instead of `No such file or directory (os error 2)`, for the files of
  `--read` and `--save` and the `/etc/resolv.conf` that
  `--list-nameservers` reads. A file error that the Rust standard library
  does not categorize prints only `other error`.
- print `the file is not valid JSON`, `the file holds unexpected JSON data`
  or `the file ends before its JSON does` for a `--read` file that is
  broken, holds other data than saved responses, or is cut short, without
  the line and column.
- print `invalid qtype` or `unsupported qtype` for `+short` with a type that
  it cannot print, e.g. `ANY` or `TYPE300`, without the type
- print `GetAdaptersAddresses failed` when `--list-nameservers` fails on
  Windows, without the Win32 error code
- no longer print a backtrace after an error when `RUST_BACKTRACE` is set

## [0.22.0] - 2026-12-22

### Added

- query the `CAA` and `SPF` types, e.g. `ch4 example.com caa`, and print their
  records as *dig* does, also with `+short`. A query name `caa` or `spf` needs
  a trailing dot, e.g. `ch4 caa.`.

### Changed

- replace the `zyn` build dependency with `quote`
- upgrade to `rsdns v0.26.0`

### Fixed

- accept a query name that holds characters such as `/`, as in
  `0/26.2.0.192.in-addr.arpa`, or escapes such as `\.` and `\DDD`, as in
  `a\.b.example`. A response with such a name is printed with special
  characters escaped as *dig* does. Both failed before.
- print `no nameservers` and exit with 1, rather than panic, when a query
  names no `@server` and the system lists no DNS servers, e.g. with an
  `/etc/resolv.conf` without a `nameserver` line.
- print TXT and HINFO text with special characters escaped as *dig* does: a
  byte outside printable ASCII as `\DDD`, and a backslash before `"` and `\`.
  A server can no longer send terminal control sequences through a TXT record,
  and text that is not UTF-8 no longer prints as `__CH4_NON_UTF8_STRING__`.
  UTF-8 text is escaped too, e.g. `caf\195\169`.
- remove undefined behaviour from reading the DNS servers of Windows, which
  `--list-nameservers` prints and a query without `@server` uses.

## [0.21.0] - 2026-12-20

### Changed

- replace the unmaintained `chrono` dependency with `jiff`
- honor the `TZ` environment variable on Windows too, in the time shown by
  `;; WHEN:`
- upgrade to `rsdns v0.24.1`

### Removed

- (breaking) remove the `net-async-std` feature, since `async-std` is
  discontinued. Build with the default `net-tokio` feature or with `net-smol`
  instead, for example `cargo install ch4 --no-default-features --features net-smol`.

## [0.20.0] - 2026-04-25

### Added

- add support for `SRV` records

### Changed

- upgrade to `rsdns v0.23.0`

## [0.19.0] - 2026-04-22

### Changed

- replace the `tera` build dependency with `zyn`. The template under
  `templates/` is now a real Rust module rather than a Jinja2-style text file,
  which makes it editor-friendly and type-checked.
- drop the external `rustfmt` post-processing step in the build script in favor
  of `prettyplease`, which formats the generated code directly.
- upgrade to `rsdns v0.22.0`

## [0.18.1] - 2026-02-06

### Changed

- upgrade to `rsdns v0.21.0`

## [0.18.0] - 2026-02-06

### Changed

- bump the MSRV to `v1.88.0`
- fix new clippy warnings
- refresh dependencies to latest

## [0.17.0] - 2025-05-16

### Changed

- moved to rust 2024 edition
- bump the MSRV to `v1.85.0`
- upgrade to `rsdns v0.20.0`

## [0.16.0] - 2024-11-01

### Changed

- replace `structopt` with latest `clap`. `structopt` is unmaintained and
  contains dependencies with security alerts
- upgrade to `sysinfo v0.32.0`
- auto-upgrade all other dependencies

## [0.15.0] - 2024-08-30

### Changed

- bump the MSRV to `1.74.0`
- upgrade to `rsdns v0.19.0`
- upgrade to `sysinfo v0.31.4`
- auto-upgrade all other dependencies

## [0.14.0] - 2024-07-12

### Changed

- do not required `rustfmt` in the build script. This makes the code formatting
  a best-effort. And allows building `ch4` on toolchains where `rustfmt` isn't
  installed.
- upgrade to `rsdns v0.18.0`
- auto-upgrade dependencies

## [0.13.0] - 2024-01-19

This is a small, but breaking, release that mainly refreshes dependencies and
updates the MSRV.

### Changed

- bump the MSRV to `1.70.0`
- upgrade to `rsdns v0.17.0` and `smol v2`
- upgrade to `windows v0.52.0`
- upgrade to `sysinfo v0.30.5`
- auto-upgrade all other dependencies

## [0.12.0] - 2023-10-21

### Added

- `ch4` now supports unknown record types, i.e. record types which are still
not officially supported in `rsdns`. Such record types can be specified following
rules of [RFC 3597 section 5] for unknown types and classes. Note that `dig`
also supports types specified in this format. The following snippet shows a
query for `CAA` records on `bbc.com`.

```text
$> ch4 TYPE257 bbc.com

; <<>> ch4 0.12.0 <<>> TYPE257 bbc.com
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 50331
;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 65494
;; QUESTION SECTION:
;bbc.com.                      IN     TYPE257

;; ANSWER SECTION:
bbc.com.                300    IN     TYPE257 \# 32 0005696f 6465666d 61696c74 6f3a7365 63757269 74794062 62632e63 6f2e756b
bbc.com.                300    IN     TYPE257 \# 25 00096973 73756577 696c6467 6c6f6261 6c736967 6e2e636f 6d
bbc.com.                300    IN     TYPE257 \# 21 00056973 73756567 6c6f6261 6c736967 6e2e636f 6d
bbc.com.                300    IN     TYPE257 \# 19 00056973 73756564 69676963 6572742e 636f6d

$> dig TYPE257 bbc.com

; <<>> DiG 9.18.18-0ubuntu2-Ubuntu <<>> TYPE257 bbc.com
;; global options: +cmd
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 25011
;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 65494
;; QUESTION SECTION:
;bbc.com.   IN CAA

;; ANSWER SECTION:
bbc.com.  116 IN CAA 0 issue "globalsign.com"
bbc.com.  116 IN CAA 0 issuewild "globalsign.com"
bbc.com.  116 IN CAA 0 iodef "mailto:security@bbc.co.uk"
bbc.com.  116 IN CAA 0 issue "digicert.com"

;; Query time: 0 msec
;; SERVER: 127.0.0.53#53(127.0.0.53) (UDP)
;; WHEN: Sat Oct 21 22:22:10 IDT 2023
;; MSG SIZE  rcvd: 181

```

[RFC 3597 section 5]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5

### Changed

- the MSRV is `1.66` now due to various dependencies
- upgrade to `rsdns v0.16.0`
- upgrade to `built v0.7.1`
- upgrade to `windows v0.51.0`
- upgrade to `tera v0.19.0`
- upgrade to `sysinfo v0.29.9`

## [0.11.2] - 2023-04-08

### Changed

- upgrade to `tera v1.18.1`
- upgrade to `base64 v0.21.0`
- upgrade to `built v0.6.0`
- upgrade to `sysinfo v0.28.4`
- upgrade to `windows v0.48.0`
- upgrade to `rsdns v0.15.0`

### Fixed

- fix `clippy::derivable_impls` warning
- fix `clippy::needless-borrow` warning

## [0.11.1] - 2022-12-23

### Added

- show `rsdns` version in `ch4 --info`

## [0.11.0] - 2022-12-23

### Changed

- the MSRV is `1.64.0` now (was `1.60.0` before)
- upgrade to `windows v0.43.0`
- upgrade to `rsdns v0.14.0`
- upgrade to `sysinfo v0.27.1`
- upgrade to `base64 v0.20.0`
- auto-update other dependencies

### Fixed

- fix `clippy::uninlined_format_args` warning

## [0.10.3] - 2022-10-04

### Changed

- refresh dependencies
- upgrade to `windows v0.42.0`
- upgrade to `tera v0.17.1`
- fix `clippy` warnings detected with the latest beta releases

## [0.10.2] - 2022-07-30

### Changed

- refresh dependencies
- upgrade to `windows v0.39.0`
- raise MSRV to `v1.60.0`

## [0.10.1] - 2022-05-27

### Changed

- refresh dependencies
- upgrade to `windows v0.37.0`

### Fixed

- fix formatting of TTL in zone file format (must be explicitly left aligned)
- fix calculation of column sizes in zone file format (skip `OPT` records in sizes calculation)

## [0.10.0] - 2022-04-29

### Changed

- upgrade to `windows v0.36.1`.
- The MSRV is `v1.59.0` now, due to upgrade to the latest windows crate version.
- upgrade to `rsdns v0.13.0`. This adds support for the underscore character `_` in domain names.

## [0.9.1] - 2022-01-21

This release only refreshes the dependencies, without changing anything in *ch4* logic itself.

### Changed

- upgrade to `windows v0.30.0`
- upgrade to `sysinfo v0.23.0`
- upgrade to `rsdns v0.12.0`

## [0.9.0] - 2021-11-20

### Added

- add support for EDNS0. EDNS is enabled by default with `version: 0` and `bufsize: 4096`

  The following options allow EDNS customization:
  - `+bufsize=<n_bytes>` - set the UDP payload size advertised in the `OPT` pseudo-record
  - `+noedns` - disable EDNS
  - `+edns[=<ver>]` - enable EDNS and optionally set a custom version

### Changed

- upgrade to `windows v0.28.0`
- upgrade to `tera v1.15.0`

## [0.8.0] - 2021-10-30

### Changed

- move to `Rust 2021`. The minimum supported rust version was raised to `1.56` (`MSRV 1.56`)
- move to `rsdns 0.8.0`

## [0.7.0] - 2021-10-01

### Added

- add `+gen` output format. The flag forces `RFC 3597` generic output on all record types,
  known and unknown alike.

  ```text
  ; <<>> ch4 0.6.0 git:096f3be <<>> crates.io +gen
  ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 9844
  ;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 0, ADDITIONAL: 0

  ;; QUESTION SECTION:
  ;crates.io.                    IN     A

  ;; ANSWER SECTION:
  crates.io.              60     IN     A      \# 4 0de2003d
  crates.io.              60     IN     A      \# 4 0de20017
  crates.io.              60     IN     A      \# 4 0de2006c
  crates.io.              60     IN     A      \# 4 0de20021

  ;; Query time: 64.822579ms
  ;; SERVER: 127.0.0.53:53
  ;; WHEN: Fri, 01 Oct 2021 00:03:10 +0300
  ;; MSG SIZE rcvd: 91
  ```

### Changed

- upgrade to `rsdns v0.6.0`
- improve `+rust` formatting option:
  1. Properly align the last, possibly shorter, line of the array.
  2. Include the line offset (in bytes) in the visual comment.
  3. Add `#[rustfmt::skip]` to the generated array.

  The output of `+rust` looks like this now.

  ```text
  // A bbc.com
  #[rustfmt::skip]
  const M0: [u8; 89] = [
      0xbf, 0xe2, 0x81, 0x80, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, // |............| 0
      0x03, 0x62, 0x62, 0x63, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, // |.bbc.com....| 12
      0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x55, 0x00, // |..........U.| 24
      0x04, 0x97, 0x65, 0xc0, 0x51, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, // |..e.Q.......| 36
      0x00, 0x00, 0x55, 0x00, 0x04, 0x97, 0x65, 0x40, 0x51, 0xc0, 0x0c, 0x00, // |..U...e@Q...| 48
      0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x55, 0x00, 0x04, 0x97, 0x65, 0x00, // |......U...e.| 60
      0x51, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x55, 0x00, // |Q.........U.| 72
      0x04, 0x97, 0x65, 0x80, 0x51, /*                                     */ // |..e.Q| 84
  ];
  ```

- support [RFC 3597 section 5](https://www.rfc-editor.org/rfc/rfc3597.html#section-5)
  for unknown record types. Unknown record data is formatted now as an array of bytes.
  Moreover, all obsolete record types are formatted this way as well. Previously, unknown record
  types were silently ignored. See `+gen` formatting option above for an output example.

## [0.6.0] - 2021-09-14

### Added

- add `-s/--save` option to save the received messages to a file, in addition to formatting them.

  The following command saves the received response to file `crates.io.ch4`:

  ```shell
  $> ch4 crates.io --save crates.io.ch4
  ```

  ```text
  ; <<>> ch4 0.5.0 git:3b1ecc4 <<>> --save crates.io.ch4 crates.io
  ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 2825
  ;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 0, ADDITIONAL: 0

  ;; QUESTION SECTION:
  ;crates.io.                    IN     A

  ;; ANSWER SECTION:
  crates.io.              60     IN     A      13.225.255.29
  crates.io.              60     IN     A      13.225.255.26
  crates.io.              60     IN     A      13.225.255.54
  crates.io.              60     IN     A      13.225.255.16

  ;; Query time: 67.559554ms
  ;; SERVER: 127.0.0.53:53
  ;; WHEN: Sat, 11 Sep 2021 10:07:19 +0300
  ;; MSG SIZE rcvd: 91
  ```

  the saved file has the following format:

  ```json
  [
    {
      "data": "CwmBgAABAAQAAAAABmNyYXRlcwJpbwAAAQABwAwAAQABAAAAPAAEDeH/HcAMAAEAAQAAADwABA3h/xrADAABAAEAAAA8AAQN4f82wAwAAQABAAAAPAAEDeH/EA==",
      "duration": {
        "nanos": 67559554,
        "secs": 0
      },
      "nameserver": "127.0.0.53:53",
      "qname": "crates.io",
      "qtype": "A",
      "timestamp": {
        "nanos": 347228847,
        "secs": 1631344039
      }
    }
  ]
  ```

- add `-r/--read` option to read messages written by `-s/--save`, instead of querying a nameserver.

  Now a message can be saved, and later read several times, possibly with different output formatting.

  ```shell
  $> ch4 --read crates.io.ch4 +rust
  ```

  ```text
  // A crates.io
  const M0: [u8; 91] = [
      0x0b, 0x09, 0x81, 0x80, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,  // |............|
      0x06, 0x63, 0x72, 0x61, 0x74, 0x65, 0x73, 0x02, 0x69, 0x6f, 0x00, 0x00,  // |.crates.io..|
      0x01, 0x00, 0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,  // |............|
      0x3c, 0x00, 0x04, 0x0d, 0xe1, 0xff, 0x1d, 0xc0, 0x0c, 0x00, 0x01, 0x00,  // |<...........|
      0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 0x0d, 0xe1, 0xff, 0x1a, 0xc0,  // |....<.......|
      0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 0x0d,  // |........<...|
      0xe1, 0xff, 0x36, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,  // |..6.........|
      0x3c, 0x00, 0x04, 0x0d, 0xe1, 0xff, 0x10,                                // |<......|
  ];
  ```

## [0.5.0] - 2021-09-10

### Added

- add `+rust` option to print DNS responses as Rust arrays.

  So, the following message:

  ```text
  $> ch4 A docs.rs

  ; <<>> ch4 0.5.0 git:45400fd <<>> A docs.rs
  ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 31431
  ;; flags: qr rd ra; QUERY: 1, ANSWER: 4, AUTHORITY: 0, ADDITIONAL: 0

  ;; QUESTION SECTION:
  ;docs.rs.                      IN     A

  ;; ANSWER SECTION:
  docs.rs.                15     IN     A      13.225.255.26
  docs.rs.                15     IN     A      13.225.255.46
  docs.rs.                15     IN     A      13.225.255.38
  docs.rs.                15     IN     A      13.225.255.105

  ;; Query time: 988.261µs
  ;; SERVER: 127.0.0.53:53
  ;; WHEN: Fri, 10 Sep 2021 07:41:11 +0300
  ;; MSG SIZE rcvd: 89
  ```

  can be printed as a Rust array the following way

  ```text
  $> ch4 A docs.rs +rust

  // A docs.rs
  const M0: [u8; 89] = [
      0xa1, 0xa7, 0x81, 0x80, 0x00, 0x01, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,  // |............|
      0x04, 0x64, 0x6f, 0x63, 0x73, 0x02, 0x72, 0x73, 0x00, 0x00, 0x01, 0x00,  // |.docs.rs....|
      0x01, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0d, 0x00,  // |............|
      0x04, 0x0d, 0xe1, 0xff, 0x1a, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00,  // |............|
      0x00, 0x00, 0x0d, 0x00, 0x04, 0x0d, 0xe1, 0xff, 0x2e, 0xc0, 0x0c, 0x00,  // |............|
      0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0d, 0x00, 0x04, 0x0d, 0xe1, 0xff,  // |............|
      0x26, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0d, 0x00,  // |&...........|
      0x04, 0x0d, 0xe1, 0xff, 0x69,                                            // |....i|
  ];
  ```

### Changed

- upgrade to `rsdns v0.5.0`
- update *ch4* documentation to be aligned with *DNS Client* definition of *rsdns*

## [0.4.0] - 2021-09-04

### Added

- support `RFC 8482` for synthetic `HINFO` response on `ANY` query.
  Till now `HINFO` record type was treated as obsolete, and its data wasn't formatted in zone output.

### Changed

- starting from this release tag names are prefixed with `v`. Old tags were adjusted accordingly.
- `UDP` is used by default for all queries, including `ANY`
- upgrade to `rsdns v0.4.0`

## [0.3.1] - 2021-08-27

### Changed

- fix `@` nameserver prefix example in the README file
- add a link to the CHANGELOG in the README file

## [0.3.0] - 2021-08-27

### Added

- add `+[no]short` flag, for compatibility with `dig`. When enabled, `ch4` performs
  CNAME flattening to find the requested record type. Only record data is printed,
  one record on a line.

### Fixed

- `-p, --port` option was fixed on Windows. Was ignored in favor of OS configured port.

### Changed

- update Cargo dependencies

### Removed

- remove `--rrset` in favor of the `+short` flag

## [0.2.0] - 2021-08-13

### Added

- update to `rsdns 0.3.0`
- support leading digits in domain names `RFC 1101`
- add installation instructions in README

## [0.1.0] - 2021-08-13

- First release

[0.1.0]: https://github.com/r-bk/ch4/releases/tag/v0.1.0
[0.2.0]: https://github.com/r-bk/ch4/compare/v0.1.0...v0.2.0
[0.3.0]: https://github.com/r-bk/ch4/compare/v0.2.0...v0.3.0
[0.3.1]: https://github.com/r-bk/ch4/compare/v0.3.0...v0.3.1
[0.4.0]: https://github.com/r-bk/ch4/compare/v0.3.1...v0.4.0
[0.5.0]: https://github.com/r-bk/ch4/compare/v0.4.0...v0.5.0
[0.6.0]: https://github.com/r-bk/ch4/compare/v0.5.0...v0.6.0
[0.7.0]: https://github.com/r-bk/ch4/compare/v0.6.0...v0.7.0
[0.8.0]: https://github.com/r-bk/ch4/compare/v0.7.0...v0.8.0
[0.9.0]: https://github.com/r-bk/ch4/compare/v0.8.0...v0.9.0
[0.9.1]: https://github.com/r-bk/ch4/compare/v0.9.0...v0.9.1
[0.10.0]: https://github.com/r-bk/ch4/compare/v0.9.1...v0.10.0
[0.10.1]: https://github.com/r-bk/ch4/compare/v0.10.0...v0.10.1
[0.10.2]: https://github.com/r-bk/ch4/compare/v0.10.1...v0.10.2
[0.10.3]: https://github.com/r-bk/ch4/compare/v0.10.2...v0.10.3
[0.11.0]: https://github.com/r-bk/ch4/compare/v0.10.3...v0.11.0
[0.11.1]: https://github.com/r-bk/ch4/compare/v0.11.0...v0.11.1
[0.11.2]: https://github.com/r-bk/ch4/compare/v0.11.1...v0.11.2
[0.12.0]: https://github.com/r-bk/ch4/compare/v0.11.2...v0.12.0
[0.13.0]: https://github.com/r-bk/ch4/compare/v0.12.0...v0.13.0
[0.14.0]: https://github.com/r-bk/ch4/compare/v0.13.0...v0.14.0
[0.15.0]: https://github.com/r-bk/ch4/compare/v0.14.0...v0.15.0
[0.16.0]: https://github.com/r-bk/ch4/compare/v0.15.0...v0.16.0
[0.17.0]: https://github.com/r-bk/ch4/compare/v0.16.0...v0.17.0
[0.18.0]: https://github.com/r-bk/ch4/compare/v0.17.0...v0.18.0
[0.18.1]: https://github.com/r-bk/ch4/compare/v0.18.0...v0.18.1
[0.19.0]: https://github.com/r-bk/ch4/compare/v0.18.1...v0.19.0
[0.20.0]: https://github.com/r-bk/ch4/compare/v0.19.0...v0.20.0
[0.21.0]: https://github.com/r-bk/ch4/compare/v0.20.0...v0.21.0
[0.22.0]: https://github.com/r-bk/ch4/compare/v0.21.0...v0.22.0
[0.23.0]: https://github.com/r-bk/ch4/compare/v0.22.0...v0.23.0
[0.23.1]: https://github.com/r-bk/ch4/compare/v0.23.0...v0.23.1
[0.24.0]: https://github.com/r-bk/ch4/compare/v0.23.1...v0.24.0
[0.25.0]: https://github.com/r-bk/ch4/compare/v0.24.0...v0.25.0
[0.26.0]: https://github.com/r-bk/ch4/compare/v0.25.0...v0.26.0
[0.27.0]: https://github.com/r-bk/ch4/compare/v0.26.0...v0.27.0
[0.27.1]: https://github.com/r-bk/ch4/compare/v0.27.0...v0.27.1
