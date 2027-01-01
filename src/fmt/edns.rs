use crate::errors::Result;
use rsdns::{
    names::Name,
    records::{
        EdnsOption, EdnsOptionCode,
        options::{
            Chain, ClientSubnet, Expire, ExtendedDnsError, LongLivedQuery, OptionData,
            ReportChannel, TcpKeepalive, UpdateLease,
        },
    },
};
use std::fmt::Write;

pub fn write_option<W: Write>(
    w: &mut W,
    option: EdnsOption<'_>,
    cookies_checked: bool,
) -> Result<()> {
    match option.code.name() {
        Some(name) => write!(w, "; {name}:")?,
        None => write!(w, "; OPT={}:", option.code)?,
    }
    match option.code {
        EdnsOptionCode::LLQ => write_as(w, option, write_llq),
        EdnsOptionCode::UPDATE_LEASE => write_as(w, option, write_update_lease),
        EdnsOptionCode::EDNS_CLIENT_SUBNET => write_as(w, option, write_ecs),
        EdnsOptionCode::EDNS_EXPIRE => write_as(w, option, write_expire),
        EdnsOptionCode::COOKIE => write_cookie(w, option.data, cookies_checked),
        EdnsOptionCode::EDNS_TCP_KEEPALIVE => write_as(w, option, write_keepalive),
        EdnsOptionCode::PADDING => write_padding(w, option.data),
        EdnsOptionCode::CHAIN => write_as(w, option, write_chain),
        EdnsOptionCode::EXTENDED_DNS_ERROR => write_as(w, option, write_ede),
        EdnsOptionCode::REPORT_CHANNEL => write_as(w, option, write_report_channel),
        _ => write_generic(w, option.data),
    }
}

fn write_as<W: Write, D: OptionData>(
    w: &mut W,
    option: EdnsOption<'_>,
    write_data: impl FnOnce(&mut W, D) -> Result<()>,
) -> Result<()> {
    match option.data_as::<D>() {
        Ok(data) => write_data(w, data),
        Err(_) => write_generic(w, option.data),
    }
}

fn write_llq<W: Write>(w: &mut W, llq: LongLivedQuery) -> Result<()> {
    write!(
        w,
        " Version: {}, Opcode: {}, Error: {}, Identifier: {}, Lifetime: {}",
        llq.version, llq.opcode, llq.error, llq.id, llq.lease
    )?;
    Ok(())
}

fn write_duration<W: Write>(w: &mut W, secs: u32) -> Result<()> {
    if secs == 0 {
        w.write_str("0 seconds")?;
        return Ok(());
    }
    let units = [
        (secs / 604800, "week"),
        (secs / 86400 % 7, "day"),
        (secs / 3600 % 24, "hour"),
        (secs / 60 % 60, "minute"),
        (secs % 60, "second"),
    ];
    let mut sep = "";
    for (count, unit) in units {
        if count != 0 {
            let plural = if count == 1 { "" } else { "s" };
            write!(w, "{sep}{count} {unit}{plural}")?;
            sep = " ";
        }
    }
    Ok(())
}

fn write_update_lease<W: Write>(w: &mut W, lease: UpdateLease) -> Result<()> {
    write!(w, " {}", lease.lease)?;
    if let Some(key_lease) = lease.key_lease {
        write!(w, "/{key_lease}")?;
    }
    w.write_str(" (")?;
    write_duration(w, lease.lease)?;
    if let Some(key_lease) = lease.key_lease {
        w.write_char('/')?;
        write_duration(w, key_lease)?;
    }
    w.write_char(')')?;
    Ok(())
}

fn write_ecs<W: Write>(w: &mut W, ecs: ClientSubnet) -> Result<()> {
    write!(
        w,
        " {}/{}/{}",
        ecs.address, ecs.source_prefix_length, ecs.scope_prefix_length
    )?;
    Ok(())
}

fn write_expire<W: Write>(w: &mut W, expire: Expire) -> Result<()> {
    write!(w, " {} (", expire.expire)?;
    write_duration(w, expire.expire)?;
    w.write_char(')')?;
    Ok(())
}

fn write_cookie<W: Write>(w: &mut W, data: &[u8], checked: bool) -> Result<()> {
    if !data.is_empty() {
        w.write_char(' ')?;
        for b in data {
            write!(w, "{b:02x}")?;
        }
        if checked {
            w.write_str(if data.len() >= 16 {
                " (good)"
            } else {
                " (echoed)"
            })?;
        }
    }
    Ok(())
}

fn write_keepalive<W: Write>(w: &mut W, keepalive: TcpKeepalive) -> Result<()> {
    let timeout = keepalive.timeout;
    write!(w, " {}.{} secs", timeout / 10, timeout % 10)?;
    Ok(())
}

fn write_padding<W: Write>(w: &mut W, data: &[u8]) -> Result<()> {
    if !data.is_empty() {
        write!(w, " ({} bytes)", data.len())?;
    }
    Ok(())
}

fn write_name<W: Write>(w: &mut W, name: &Name) -> Result<()> {
    let name = name.to_string();
    let name = match name.as_str() {
        "." => ".",
        s => s.strip_suffix('.').unwrap_or(s),
    };
    write!(w, " \"{name}\"")?;
    Ok(())
}

fn write_chain<W: Write>(w: &mut W, chain: Chain) -> Result<()> {
    if let Some(ref name) = chain.closest_trust_point {
        write_name(w, name)?;
    }
    Ok(())
}

fn write_ede<W: Write>(w: &mut W, ede: ExtendedDnsError) -> Result<()> {
    write!(w, " {}", ede.info_code.value())?;
    if let Some(name) = ede.info_code.name() {
        write!(w, " ({name})")?;
    }
    if !ede.extra_text.is_empty() {
        w.write_str(": (")?;
        write_printable(w, ede.extra_text.as_bytes())?;
        w.write_char(')')?;
    }
    Ok(())
}

fn write_generic<W: Write>(w: &mut W, data: &[u8]) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    w.write_char(' ')?;
    for b in data {
        write!(w, "{b:02x} ")?;
    }
    w.write_str("(\"")?;
    write_printable(w, data)?;
    w.write_str("\")")?;
    Ok(())
}

fn write_report_channel<W: Write>(w: &mut W, channel: ReportChannel) -> Result<()> {
    write_name(w, &channel.agent_domain)
}

fn write_printable<W: Write>(w: &mut W, bytes: &[u8]) -> Result<()> {
    for &b in bytes {
        let c = if b == b' ' || b.is_ascii_graphic() {
            b as char
        } else {
            '.'
        };
        w.write_char(c)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Prints an option as the pseudosection does.
    fn print(code: EdnsOptionCode, data: &[u8]) -> String {
        let mut output = String::new();
        write_option(&mut output, EdnsOption { code, data }, false)
            .expect("failed to print the option");
        output
    }

    // Exercises the generic form of an option, which dig prints for an option
    // it has no form of its own for: the data in hex, followed by its
    // printable characters. Simulates the NSID of a server, data with bytes
    // outside printable ASCII, the empty option of a query, and an option
    // that IANA does not assign, which is printed by its number.
    #[test]
    fn option_prints_generic() {
        // the name of the option, the octets in hex and the text
        let nsid = print(EdnsOptionCode::NSID, b"ns1");
        assert_eq!(nsid, r#"; NSID: 6e 73 31 ("ns1")"#);

        // a control character, DEL and a byte above 127 are printed as dots
        let nsid = print(EdnsOptionCode::NSID, b"a \x00\x7f\x80\"");
        assert_eq!(nsid, r#"; NSID: 61 20 00 7f 80 22 ("a ..."")"#);

        // an empty option is its name alone
        assert_eq!(print(EdnsOptionCode::NSID, b""), "; NSID:");

        // an option without a name is printed by its number
        let unknown = print(EdnsOptionCode::from(65001), b"\xde\xad");
        assert_eq!(unknown, r#"; OPT=65001: de ad ("..")"#);
    }

    // Exercises the LLQ option, which dig prints as its fields, each named.
    // Simulates the response of a server that sets up a long-lived query for
    // an hour, and data that rsdns refuses: an octet short.
    #[test]
    fn llq_prints_fields() {
        let print = |data: &[u8]| print(EdnsOptionCode::LLQ, data);

        // version 1, opcode 1 (setup), no error, an identifier and a lease
        let mut data = b"\x00\x01\x00\x01\x00\x00".to_vec();
        data.extend_from_slice(b"\x01\x02\x03\x04\x05\x06\x07\x08\x00\x00\x0e\x10");
        assert_eq!(
            print(&data),
            "; LLQ: Version: 1, Opcode: 1, Error: 0, Identifier: 72623859790382856, \
             Lifetime: 3600"
        );

        // data an octet short prints in the generic form
        let llq = print(&data[..17]);
        assert!(llq.starts_with("; LLQ: 00 01 00 01 00 00 01 02 "), "{llq}");
    }

    // Exercises the Update Lease option, which dig prints as the lease and
    // the key lease in seconds, followed by the same as a duration. Simulates
    // the response of a server to an update with a lease alone, one with a
    // key lease too, and data that rsdns refuses: five octets.
    #[test]
    fn update_lease_prints_leases() {
        let print = |data: &[u8]| print(EdnsOptionCode::UPDATE_LEASE, data);

        // the lease alone
        let lease = print(b"\x00\x00\x0e\x10");
        assert_eq!(lease, "; Update Lease: 3600 (1 hour)");

        // the lease and the key lease
        let lease = print(b"\x00\x00\x0e\x10\x00\x00\x1c\x20");
        assert_eq!(lease, "; Update Lease: 3600/7200 (1 hour/2 hours)");

        // data of five octets prints in the generic form
        let lease = print(b"\x00\x00\x0e\x10\x00");
        assert_eq!(lease, r#"; Update Lease: 00 00 0e 10 00 (".....")"#);
    }

    // Exercises the edns-client-subnet option, which dig prints as the address
    // with the source and the scope prefix lengths. Simulates the responses of
    // a server to an IPv4 /24, to an IPv6 /56 with a scope of /48, and to the
    // /0 of a client that keeps its address private, and data that rsdns
    // refuses: an address with bits set past the source prefix.
    #[test]
    fn ecs_prints_address_and_prefixes() {
        let print = |data: &[u8]| print(EdnsOptionCode::EDNS_CLIENT_SUBNET, data);

        // the address, the source prefix length and the scope prefix length
        let ecs = print(b"\x00\x01\x18\x00\xc0\x00\x02");
        assert_eq!(ecs, "; edns-client-subnet: 192.0.2.0/24/0");
        let ecs = print(b"\x00\x02\x38\x30\x20\x01\x0d\xb8\x00\x01\x02");
        assert_eq!(ecs, "; edns-client-subnet: 2001:db8:1:200::/56/48");
        let ecs = print(b"\x00\x01\x00\x00");
        assert_eq!(ecs, "; edns-client-subnet: 0.0.0.0/0/0");

        // an address with bits past the prefix prints in the generic form
        let ecs = print(b"\x00\x01\x17\x00\xc0\x00\x03");
        assert_eq!(
            ecs,
            r#"; edns-client-subnet: 00 01 17 00 c0 00 03 (".......")"#
        );
    }

    // Exercises the EDNS EXPIRE option, which dig prints as the expire timer
    // in seconds, followed by the same as a duration of weeks, days, hours,
    // minutes and seconds, of which it leaves out those that are zero.
    // Simulates the responses of a secondary server of a zone that expires in
    // two weeks less four seconds, in a day, in a minute and a second, and of
    // one whose zone expires now, and the empty option of a query.
    #[test]
    fn expire_prints_seconds_and_duration() {
        let print = |data: &[u8]| print(EdnsOptionCode::EDNS_EXPIRE, data);

        // the seconds and every unit that is not zero
        let expire = print(b"\x00\x12\x74\xfc");
        assert_eq!(
            expire,
            "; EDNS EXPIRE: 1209596 (1 week 6 days 23 hours 59 minutes 56 seconds)"
        );
        let expire = print(b"\x00\x01\x51\x80");
        assert_eq!(expire, "; EDNS EXPIRE: 86400 (1 day)");
        let expire = print(b"\x00\x00\x00\x3d");
        assert_eq!(expire, "; EDNS EXPIRE: 61 (1 minute 1 second)");

        // zero is zero seconds
        let expire = print(b"\x00\x00\x00\x00");
        assert_eq!(expire, "; EDNS EXPIRE: 0 (0 seconds)");

        // the empty option of a query is its name alone
        assert_eq!(print(b""), "; EDNS EXPIRE:");
    }

    // Exercises the COOKIE option, which dig prints as one string of hex
    // digits. Simulates a response that echoes the client cookie alone, and
    // one that adds a server cookie of 16 octets.
    #[test]
    fn cookie_prints_hex() {
        let print = |data: &[u8]| print(EdnsOptionCode::COOKIE, data);

        // the client cookie alone
        let cookie = print(b"\x01\x23\x45\x67\x89\xab\xcd\xef");
        assert_eq!(cookie, "; COOKIE: 0123456789abcdef");

        // the client cookie followed by the server cookie
        let mut data = b"\x01\x23\x45\x67\x89\xab\xcd\xef".to_vec();
        data.extend_from_slice(b"\x01\x00\x00\x00\x6b\x37\x8f\xb1ABCDEFGH");
        let cookie = print(&data);
        assert_eq!(
            cookie,
            "; COOKIE: 0123456789abcdef010000006b378fb14142434445464748"
        );
    }

    // Exercises a COOKIE option that rsdns checked, which dig follows with
    // whether the server sent a cookie of its own: good when it did, echoed
    // when it sent back the client cookie alone. Simulates the two responses
    // to a query that carried cookies.
    #[test]
    fn checked_cookie_prints_verdict() {
        let print = |data: &[u8]| {
            let mut output = String::new();
            let option = EdnsOption {
                code: EdnsOptionCode::COOKIE,
                data,
            };
            write_option(&mut output, option, true).expect("failed to print the option");
            output
        };

        // the client cookie alone is echoed
        assert_eq!(print(&[1; 8]), "; COOKIE: 0101010101010101 (echoed)");

        // a server cookie after the client cookie is good
        let cookie = print(&[1; 16]);
        assert_eq!(cookie, "; COOKIE: 01010101010101010101010101010101 (good)");
    }

    // Exercises the edns-tcp-keepalive option, which dig prints as the timeout
    // in seconds, from its units of 100 milliseconds. Simulates a server that
    // keeps a connection open for 30 seconds, one for half a second, the
    // empty option of a query, and data that rsdns refuses: three octets.
    #[test]
    fn keepalive_prints_seconds() {
        let print = |data: &[u8]| print(EdnsOptionCode::EDNS_TCP_KEEPALIVE, data);

        // the timeout in seconds, with the tenths
        assert_eq!(print(b"\x01\x2c"), "; edns-tcp-keepalive: 30.0 secs");
        assert_eq!(print(b"\x00\x05"), "; edns-tcp-keepalive: 0.5 secs");

        // the empty option of a query is its name alone
        assert_eq!(print(b""), "; edns-tcp-keepalive:");

        // data of three octets prints in the generic form
        let keepalive = print(b"\x01\x2c\x00");
        assert_eq!(keepalive, r#"; edns-tcp-keepalive: 01 2c 00 (".,.")"#);
    }

    // Exercises the Padding option, which dig prints as its length. Simulates
    // the padding of a response to a block of 128 octets and the empty option
    // of a query.
    #[test]
    fn padding_prints_length() {
        let print = |data: &[u8]| print(EdnsOptionCode::PADDING, data);

        // the length alone
        assert_eq!(print(&[0; 102]), "; Padding: (102 bytes)");

        // the empty option of a query is its name alone
        assert_eq!(print(b""), "; Padding:");
    }

    // Exercises the CHAIN option, which dig prints as the name of the closest
    // trust point, quoted and without its final dot. Simulates a response
    // that names a zone, one that names the root, a name with a dot and a
    // double quote inside a label, the empty option of a query, and data that
    // rsdns refuses: a compressed name.
    #[test]
    fn chain_prints_name() {
        let print = |data: &[u8]| print(EdnsOptionCode::CHAIN, data);

        // the name, quoted, without its final dot
        assert_eq!(print(b"\x07example\x00"), r#"; CHAIN: "example""#);

        // the root is a dot
        assert_eq!(print(b"\x00"), r#"; CHAIN: ".""#);

        // a dot and a double quote inside a label are escaped
        assert_eq!(print(b"\x04a.b\"\x00"), r#"; CHAIN: "a\.b\"""#);

        // the empty option of a query is its name alone
        assert_eq!(print(b""), "; CHAIN:");

        // a compressed name prints in the generic form
        assert_eq!(print(b"\xc0\x0c"), r#"; CHAIN: c0 0c ("..")"#);
    }

    // Exercises the Report-Channel option, which dig prints as the agent
    // domain, quoted and without its final dot. Simulates a server that names
    // the domain of its monitoring agent.
    #[test]
    fn report_channel_prints_name() {
        // the agent domain, quoted, without its final dot
        let channel = print(EdnsOptionCode::REPORT_CHANNEL, b"\x05agent\x07example\x00");
        assert_eq!(channel, r#"; Report-Channel: "agent.example""#);
    }

    // Exercises the Extended DNS Error option, which dig prints as its code,
    // the name of the code and the text of the server. Simulates the reason
    // of a validating resolver for a SERVFAIL, an error without a text, a
    // code that IANA does not assign, a text with a control character and
    // letters outside ASCII, and data that rsdns refuses: text that is not
    // UTF-8 and data shorter than a code.
    #[test]
    fn ede_prints_code_and_text() {
        let print = |data: &[u8]| print(EdnsOptionCode::EXTENDED_DNS_ERROR, data);

        // the code, its name and the text
        let ede = print(b"\x00\x09no SEP matching the DS found for dnssec-failed.org.");
        assert_eq!(
            ede,
            "; Extended DNS Error: 9 (DNSKEY Missing): \
             (no SEP matching the DS found for dnssec-failed.org.)"
        );

        // the code and its name alone, without a text
        let ede = print(b"\x00\x12");
        assert_eq!(ede, "; Extended DNS Error: 18 (Prohibited)");

        // a code without a name is its number
        let ede = print(b"\x00\x63text");
        assert_eq!(ede, "; Extended DNS Error: 99: (text)");

        // every byte of the text outside printable ASCII is a dot
        let ede = print("\x00\x00\x1b[2Jcaf\u{e9}".as_bytes());
        assert_eq!(ede, "; Extended DNS Error: 0 (Other Error): (.[2Jcaf..)");

        // text that is not UTF-8 and a lone octet print in the generic form
        let ede = print(b"\x00\x14\xff");
        assert_eq!(ede, r#"; Extended DNS Error: 00 14 ff ("...")"#);
        let ede = print(b"\x01");
        assert_eq!(ede, r#"; Extended DNS Error: 01 (".")"#);
    }
}
