# Differences from dig

*ch4* takes some of the options of *dig* and adds its own. `-t`, `-b` and `-r`
mean something else in *dig*: the query type, the source address, and not to
read `~/.digrc`. ch4 also differs from *dig* in these:

- Output:
  - ch4 aligns the columns with spaces, where *dig* uses tabs.
  - ch4 prints none of the lines `;; global options:`, `;; Got answer:` and
    `;; WARNING:` of *dig*, such as `;; WARNING: recursion requested but not
    available`.
  - ch4 prints the query time as `206.514565ms` where *dig* prints
    `206 msec`, the nameserver as `address:port`, and the time of the query
    as RFC 2822 writes it.
  - ch4 names the EDNS options and the Extended DNS Error codes as the IANA
    registry does, e.g. `Extended DNS Error` and `edns-client-subnet` where
    *dig* prints `EDE` and `CLIENT-SUBNET`.
  - ch4 prints the data of `edns-key-tag` and of the options 16 and 17 in hex,
    which *dig* prints as numbers.
  - ch4 prints every byte of the text of an Extended DNS Error outside
    printable ASCII as a dot, where *dig* prints the bytes above 127 as they
    are when the text is UTF-8.
  - ch4 names the response codes 11 and 17 to 22, which *dig* prints as
    `RESERVED11` and `?17` to `?22`.
  - ch4 prints an `A` record of class `CH` in the generic format, where *dig*
    prints its name and Chaosnet address.
- `+short`:
  - fails on an error response code, such as NXDOMAIN, and on a response
    without a record of the query type, and ch4 exits with 1. *dig* prints
    nothing and exits with 0.
  - prints the records of the query type alone: neither the `CNAME` records
    that lead to them, nor their `RRSIG` records with `+dnssec`.
  - fails on a query of type `ANY` or of a type whose data ch4 does not
    print, and on a query of class `ANY` or `NONE`.
- Options:
  - `+notcp` keeps a truncated response, where *dig* still repeats the query
    over TCP unless given `+ignore`.
  - `+keepalive` needs `+tcp`, where *dig* sends the option over UDP too.
  - `+subnet` fails on a prefix length longer than the address, which *dig*
    cuts to the length of the address.
  - `+ednsopt` takes the option code as a number alone, fails on the option
    10 without `+nocookie`, and on the option 11 without `+tcp`.
  - ch4 prints the `BADVERS` response to `+edns=1`, where *dig* repeats the
    query with version 0.
- Queries:
  - ch4 sends nothing when no name is given, where *dig* asks for the `NS`
    records of the root.
  - ch4 queries every name with the one type, class and set of options of the
    command line, where *dig* takes them for each name.
  - ch4 stops at the first name whose query fails, where *dig* goes on with
    the rest.
  - ch4 sends a query of type `ANY` over UDP, where *dig* uses TCP.
  - ch4 refuses the query types `AXFR` and `IXFR`, with which *dig* transfers
    a zone.
  - ch4 queries the first nameserver of the OS alone, where *dig* tries each
    of them.
  - ch4 queries the first address of a nameserver given by name, where *dig*
    tries each address in turn.
  - ch4 drops a response with another client cookie than the one it sent, or
    with a malformed COOKIE option: over UDP it waits for another until the
    query times out, and over TCP the query fails. *dig* prints the first
    with `(bad)`, and either prints the second with a warning or refuses it.
