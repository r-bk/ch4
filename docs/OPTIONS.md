# Options

The positional arguments come in any order, and a later one overrides an
earlier one. A word that is neither an option, a query type nor a query class
is a name to query. A trailing dot makes a type or a class a name, e.g. `A.`
or `CH.`.

`ch4 --help` lists every option.

## Query

| Option                | Meaning                                                                                                   |
| --------------------- | --------------------------------------------------------------------------------------------------------- |
| `<name>`              | the name to query; several names make several queries                                                     |
| `@<nameserver>`       | the nameserver, by address or by name; the first nameserver of the OS by default                          |
| `<qtype>`             | the query type, e.g. `A`, `MX` or `HTTPS`; `A` by default                                                 |
| `<qclass>`            | the query class, e.g. `IN`, `CH` or `CLASS<n>`; `IN` by default                                           |
| `-p`, `--port`        | the port of the nameserver; 53 by default                                                                 |
| `-b`, `--bind-device` | the network interface that sends the queries; on Linux, in the build with tokio and the `socket2` feature |

## Transport

| Option                   | Meaning                                                                                                      | RFC        |
| ------------------------ | ------------------------------------------------------------------------------------------------------------ | ---------- |
| `+udp`                   | UDP, and TCP after a truncated response; the default                                                         | [RFC 7766] |
| `+tcp`                   | TCP alone                                                                                                    | [RFC 7766] |
| `+notcp`                 | UDP alone; a truncated response prints as it is                                                              |            |
| `-t`, `--query-timeout`  | how long to wait in ms before sending an unanswered UDP query again; 2000 by default, 0 never sends it again |            |
| `-l`, `--query-lifetime` | how long a query may take in ms, with every send; 10000 by default                                           |            |

## Flags

| Option        | Meaning                                                                                                                               | RFC        |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------- | ---------- |
| `+[no]rec`    | sets (clears) the RD flag, which asks for recursion; set by default                                                                   | [RFC 1035] |
| `+[no]adflag` | sets (clears) the AD flag; set by default                                                                                             | [RFC 6840] |
| `+[no]cdflag` | sets (clears) the CD flag, which asks not to check DNSSEC; clear by default                                                           | [RFC 4035] |
| `+[no]dnssec` | sets (clears) the DO flag, which asks for the DNSSEC records; enables EDNS; clear by default                                          | [RFC 3225] |
| `+[no]coflag` | sets (clears) the CO flag, which asks a server with compact denial for NXDOMAIN rather than NOERROR, with `+dnssec`; clear by default | [RFC 9824] |

## EDNS

| Option                 | Meaning                                                                                                                                           | RFC                    |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| `+[no]edns[=#]`        | enables (disables) EDNS, and sets its version, 0 to 255; version 0 by default                                                                     | [RFC 6891]             |
| `+bufsize=#`           | the UDP payload size, 512 to 65535; 1232 by default                                                                                               | [RFC 6891]             |
| `+[no]cookie`          | sends and checks (does not send) DNS cookies; enables EDNS; sent by default                                                                       | [RFC 7873], [RFC 9018] |
| `+[no]nsid`            | asks (does not ask) the server for its identifier; enables EDNS                                                                                   | [RFC 5001]             |
| `+[no]subnet=addr[/#]` | sends (does not send) the client subnet, with the length of the address as the prefix length by default; `0` stands for `0.0.0.0/0`; enables EDNS | [RFC 7871]             |
| `+[no]expire`          | asks (does not ask) the server for the expire timer of the zone                                                                                   | [RFC 7314]             |
| `+[no]keepalive`       | asks (does not ask) the server how long it keeps an idle TCP connection open; needs `+tcp`                                                        | [RFC 7828]             |
| `+ednsopt=#[:hex]`     | sends the option of the code, with the data in hex, empty by default; may be repeated                                                             | [RFC 6891]             |
| `+noednsopt`           | sends none of the options of `+ednsopt`                                                                                                           |                        |

## Output and files

| Option                | Meaning                                                                                     | RFC        |
| --------------------- | ------------------------------------------------------------------------------------------- | ---------- |
| `+[no]short`          | prints (does not print) the record data alone, one record on a line                         |            |
| `+[no]rust`           | prints (does not print) the response as a Rust array                                        |            |
| `+[no]gen`            | prints (does not print) every record in the generic format, not only those of unknown types | [RFC 3597] |
| `-s`, `--save <path>` | saves the responses to a file                                                               |            |
| `-r`, `--read <path>` | prints the responses saved in a file, rather than querying                                  |            |
| `--list-nameservers`  | lists the nameservers of the OS                                                             |            |
| `--info`              | prints the build information                                                                |            |

[RFC 1035]: https://www.rfc-editor.org/rfc/rfc1035.html
[RFC 3597]: https://www.rfc-editor.org/rfc/rfc3597.html#section-5
[RFC 3225]: https://www.rfc-editor.org/rfc/rfc3225.html
[RFC 4035]: https://www.rfc-editor.org/rfc/rfc4035.html
[RFC 5001]: https://www.rfc-editor.org/rfc/rfc5001.html
[RFC 6840]: https://www.rfc-editor.org/rfc/rfc6840.html#section-5.7
[RFC 6891]: https://www.rfc-editor.org/rfc/rfc6891.html
[RFC 7314]: https://www.rfc-editor.org/rfc/rfc7314.html
[RFC 7766]: https://www.rfc-editor.org/rfc/rfc7766.html
[RFC 7828]: https://www.rfc-editor.org/rfc/rfc7828.html
[RFC 7871]: https://www.rfc-editor.org/rfc/rfc7871.html
[RFC 7873]: https://www.rfc-editor.org/rfc/rfc7873.html
[RFC 9018]: https://www.rfc-editor.org/rfc/rfc9018.html
[RFC 9824]: https://www.rfc-editor.org/rfc/rfc9824.html
