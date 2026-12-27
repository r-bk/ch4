use crate::errors::Result;
use rsdns::records::data;
use std::fmt::Write;

const HEX_SPLIT: usize = 56;

macro_rules! obsolete {
    ($RR:ident) => {
        // https://en.wikipedia.org/wiki/List_of_DNS_record_types#Obsolete_record_types
        impl<W: Write> RDataFormatter<W, data::$RR> for RDataFmt {
            fn fmt(w: &mut W, _d: &data::$RR) -> Result<()> {
                write!(w, "OBSOLETE RTYPE")?;
                Ok(())
            }
        }
    };
}

fn write_text<W: Write>(w: &mut W, text: &[u8]) -> Result<()> {
    w.write_char('"')?;
    for &b in text {
        match b {
            b'"' | b'\\' => write!(w, "\\{}", b as char)?,
            0x20..=0x7e => w.write_char(b as char)?,
            _ => write!(w, "\\{b:03}")?,
        }
    }
    w.write_char('"')?;
    Ok(())
}

fn write_tag<W: Write>(w: &mut W, tag: &[u8]) -> Result<()> {
    for &b in tag {
        match b {
            b'"' | b'\\' | b'@' | b';' => write!(w, "\\{}", b as char)?,
            0x21..=0x7e => w.write_char(b as char)?,
            _ => write!(w, "\\{b:03}")?,
        }
    }
    Ok(())
}

fn write_hex<W: Write>(w: &mut W, bytes: &[u8]) -> Result<()> {
    for (i, chunk) in bytes.chunks(HEX_SPLIT / 2).enumerate() {
        if i > 0 {
            w.write_char(' ')?;
        }
        for b in chunk {
            write!(w, "{b:02X}")?;
        }
    }
    Ok(())
}

pub trait RDataFormatter<W: Write, D: data::RData> {
    fn fmt(w: &mut W, d: &D) -> Result<()>;
}

pub struct RDataFmt;

impl<W: Write> RDataFormatter<W, data::A> for RDataFmt {
    fn fmt(w: &mut W, d: &data::A) -> Result<()> {
        write!(w, "{}", d.address)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Ns> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Ns) -> Result<()> {
        write!(w, "{}", d.nsdname)?;
        Ok(())
    }
}

obsolete!(Md);
obsolete!(Mf);

impl<W: Write> RDataFormatter<W, data::Cname> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Cname) -> Result<()> {
        write!(w, "{}", d.cname)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Soa> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Soa) -> Result<()> {
        write!(
            w,
            "{} {} {} {} {} {} {}",
            d.mname, d.rname, d.serial, d.refresh, d.retry, d.expire, d.minimum,
        )?;
        Ok(())
    }
}

obsolete!(Mb);
obsolete!(Mg);
obsolete!(Mr);
obsolete!(Null);
obsolete!(Wks);

impl<W: Write> RDataFormatter<W, data::Ptr> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Ptr) -> Result<()> {
        write!(w, "{}", d.ptrdname)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Hinfo> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Hinfo) -> Result<()> {
        write_text(w, &d.cpu)?;
        w.write_char(' ')?;
        write_text(w, &d.os)
    }
}

obsolete!(Minfo);

impl<W: Write> RDataFormatter<W, data::Mx> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Mx) -> Result<()> {
        write!(w, "{} {}", d.preference, d.exchange)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Txt> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Txt) -> Result<()> {
        write_text(w, &d.text)
    }
}

impl<W: Write> RDataFormatter<W, data::Aaaa> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Aaaa) -> Result<()> {
        write!(w, "{}", d.address)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Srv> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Srv) -> Result<()> {
        write!(w, "{} {} {} {}", d.priority, d.weight, d.port, d.target)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Spf> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Spf) -> Result<()> {
        write_text(w, &d.text)
    }
}

impl<W: Write> RDataFormatter<W, data::Caa> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Caa) -> Result<()> {
        write!(w, "{} ", d.flags)?;
        write_tag(w, &d.tag)?;
        w.write_char(' ')?;
        write_text(w, &d.value)
    }
}

impl<W: Write> RDataFormatter<W, data::Ds> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Ds) -> Result<()> {
        write!(w, "{} {} {} ", d.key_tag, d.algorithm, d.digest_type)?;
        write_hex(w, &d.digest)
    }
}

impl<W: Write> RDataFormatter<W, data::Sshfp> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Sshfp) -> Result<()> {
        write!(w, "{} {}", d.algorithm, d.fingerprint_type)?;
        if !d.fingerprint.is_empty() {
            w.write_char(' ')?;
            write_hex(w, &d.fingerprint)?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Tlsa> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Tlsa) -> Result<()> {
        write!(
            w,
            "{} {} {} ",
            d.certificate_usage, d.selector, d.matching_type
        )?;
        write_hex(w, &d.association_data)
    }
}

impl<W: Write> RDataFormatter<W, data::Naptr> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Naptr) -> Result<()> {
        write!(w, "{} {} ", d.order, d.preference)?;
        write_text(w, &d.flags)?;
        w.write_char(' ')?;
        write_text(w, &d.services)?;
        w.write_char(' ')?;
        write_text(w, &d.regexp)?;
        write!(w, " {}", d.replacement)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Formats the record data d as ch4 prints it.
    fn fmt<D: data::RData>(d: &D) -> String
    where
        RDataFmt: RDataFormatter<String, D>,
    {
        let mut s = String::new();
        RDataFmt::fmt(&mut s, d).expect("failed to format record data");
        s
    }

    // Exercises the escapes of TXT text, which follow dig: \DDD for a byte
    // outside printable ASCII, a backslash before a double quote or a
    // backslash. Simulates text that a server controls.
    #[test]
    fn txt_escapes_like_dig() {
        let cases: [(&[u8], &str); 7] = [
            // printable ASCII, the space included, prints as it is
            (b"v=spf1 -all", r#""v=spf1 -all""#),
            // the bounds of printable ASCII: the space and ~ print as they
            // are, 0x1f and 0x00 below them as \DDD
            (b"sp ace~\x1f\x00", r#""sp ace~\031\000""#),
            // a double quote and a backslash take a backslash
            (b"a\"b\\c", r#""a\"b\\c""#),
            // a terminal escape sequence and DEL print as \DDD
            (b"\x1b[2Jx\x7f", r#""\027[2Jx\127""#),
            // UTF-8 prints byte by byte: the two bytes of e with an acute
            (b"caf\xc3\xa9", r#""caf\195\169""#),
            // a byte that is not UTF-8
            (b"\xff", r#""\255""#),
            // empty text
            (b"", r#""""#),
        ];
        for (text, printed) in cases {
            // format a record that holds the text and compare with dig
            let txt = data::Txt {
                text: text.to_vec(),
            };
            assert_eq!(fmt(&txt), printed);
        }
    }

    // Exercises HINFO, whose two strings are escaped one by one.
    #[test]
    fn hinfo_escapes_both_strings() {
        // format a record whose CPU holds a double quote and whose OS ends
        // with a newline, and compare with dig
        let hinfo = data::Hinfo {
            cpu: b"x86\"64".to_vec(),
            os: b"Linux\n".to_vec(),
        };
        assert_eq!(fmt(&hinfo), r#""x86\"64" "Linux\010""#);
    }

    // Exercises SPF, whose text is escaped as TXT text is.
    #[test]
    fn spf_escapes_like_txt() {
        // format a record whose text holds double quotes and ends with ESC,
        // and compare with dig
        let spf = data::Spf {
            text: b"v=spf1 \"x\" -all\x1b".to_vec(),
        };
        assert_eq!(fmt(&spf), r#""v=spf1 \"x\" -all\027""#);
    }

    // Exercises CAA, printed as dig does: the flags, the tag without quotes
    // and the value in quotes. Simulates records with plain and with hostile
    // tags and values.
    #[test]
    fn caa_prints_like_dig() {
        let cases: [(u8, &[u8], &[u8], &str); 4] = [
            // a plain issue record
            (
                0,
                b"issue",
                b"letsencrypt.org",
                r#"0 issue "letsencrypt.org""#,
            ),
            // the Issuer Critical flag and a value with a double quote
            (
                128,
                b"iodef",
                b"mailto:a\"b@example.com",
                r#"128 iodef "mailto:a\"b@example.com""#,
            ),
            // a tag with the characters that dig escapes outside quotes: a
            // double quote, a backslash, @, ;, a space and a zero byte
            (0, b"a\"\\@; \x00", b"", r#"0 a\"\\\@\;\032\000 """#),
            // a value with a terminal escape sequence and a byte past ASCII
            (0, b"issue", b"\x1b[2J\xff", r#"0 issue "\027[2J\255""#),
        ];
        for (flags, tag, value, printed) in cases {
            // format a record of the case and compare with dig
            let caa = data::Caa {
                flags,
                tag: tag.to_vec(),
                value: value.to_vec(),
            };
            assert_eq!(fmt(&caa), printed);
        }
    }

    // Exercises DS, printed as dig does: the key tag, the algorithm and the
    // digest type as numbers, and the digest in uppercase hex with a space
    // after every 56 digits, as dig splits it by default.
    #[test]
    fn ds_prints_like_dig() {
        let digest = |n: usize| (0..n).map(|i| i as u8).collect::<Vec<u8>>();
        let cases = [
            // a SHA-1 digest, shorter than one split
            (
                1,
                8,
                1,
                digest(20),
                "1 8 1 000102030405060708090A0B0C0D0E0F10111213",
            ),
            // a digest of exactly 56 digits takes no space
            (
                2,
                13,
                200,
                digest(28),
                "2 13 200 000102030405060708090A0B0C0D0E0F101112131415161718191A1B",
            ),
            // one byte past 56 digits starts a second group
            (
                3,
                13,
                200,
                digest(29),
                "3 13 200 000102030405060708090A0B0C0D0E0F101112131415161718191A1B 1C",
            ),
            // a SHA-256 digest
            (
                2371,
                13,
                2,
                digest(32),
                "2371 13 2 000102030405060708090A0B0C0D0E0F101112131415161718191A1B \
                 1C1D1E1F",
            ),
            // a long digest, the largest key tag, and an algorithm and a
            // digest type with no name
            (
                65535,
                200,
                200,
                digest(100),
                "65535 200 200 000102030405060708090A0B0C0D0E0F101112131415161718191A1B \
                 1C1D1E1F202122232425262728292A2B2C2D2E2F3031323334353637 \
                 38393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F50515253 \
                 5455565758595A5B5C5D5E5F60616263",
            ),
            // a one-byte digest and zero fields
            (0, 0, 0, vec![0xab], "0 0 0 AB"),
        ];
        for (key_tag, algorithm, digest_type, digest, printed) in cases {
            // format a record of the case and compare with dig
            let ds = data::Ds {
                key_tag,
                algorithm: algorithm.into(),
                digest_type: digest_type.into(),
                digest,
            };
            assert_eq!(fmt(&ds), printed);
        }
    }

    // Exercises SSHFP, printed as dig does: the algorithm and the
    // fingerprint type as numbers, and the fingerprint in uppercase hex split
    // as a DS digest is. Simulates a record without a fingerprint.
    #[test]
    fn sshfp_prints_like_dig() {
        let fingerprint = |n: usize| (0..n).map(|i| i as u8).collect::<Vec<u8>>();
        let cases = [
            // an Ed25519 key with a SHA-1 fingerprint
            (
                4,
                1,
                fingerprint(20),
                "4 1 000102030405060708090A0B0C0D0E0F10111213",
            ),
            // a SHA-256 fingerprint, split after 56 digits
            (
                4,
                2,
                fingerprint(32),
                "4 2 000102030405060708090A0B0C0D0E0F101112131415161718191A1B 1C1D1E1F",
            ),
            // an algorithm and a fingerprint type with no name
            (200, 200, vec![0xab], "200 200 AB"),
            // no fingerprint prints the two numbers alone
            (1, 3, vec![], "1 3"),
        ];
        for (algorithm, fingerprint_type, fingerprint, printed) in cases {
            // format a record of the case and compare with dig
            let sshfp = data::Sshfp {
                algorithm: algorithm.into(),
                fingerprint_type: fingerprint_type.into(),
                fingerprint,
            };
            assert_eq!(fmt(&sshfp), printed);
        }
    }

    // Exercises TLSA, printed as dig does: the certificate usage, the
    // selector and the matching type as numbers, and the certificate
    // association data in uppercase hex split as a DS digest is.
    #[test]
    fn tlsa_prints_like_dig() {
        let data = |n: usize| (0..n).map(|i| i as u8).collect::<Vec<u8>>();
        let cases = [
            // a DANE-EE record with the SHA-256 digest of a public key
            (
                3,
                1,
                1,
                data(32),
                "3 1 1 000102030405060708090A0B0C0D0E0F101112131415161718191A1B 1C1D1E1F",
            ),
            // a whole certificate, split after every 56 digits
            (
                0,
                0,
                0,
                data(100),
                "0 0 0 000102030405060708090A0B0C0D0E0F101112131415161718191A1B \
                 1C1D1E1F202122232425262728292A2B2C2D2E2F3031323334353637 \
                 38393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F50515253 \
                 5455565758595A5B5C5D5E5F60616263",
            ),
            // one byte of data and values with no name
            (200, 200, 200, vec![0x01], "200 200 200 01"),
        ];
        for (certificate_usage, selector, matching_type, association_data, printed) in cases {
            // format a record of the case and compare with dig
            let tlsa = data::Tlsa {
                certificate_usage: certificate_usage.into(),
                selector: selector.into(),
                matching_type: matching_type.into(),
                association_data,
            };
            assert_eq!(fmt(&tlsa), printed);
        }
    }

    // Exercises NAPTR, printed as dig does: the order and the preference,
    // the flags, the services and the regular expression in quotes and
    // escaped as TXT text is, and the replacement name. Simulates strings
    // that a server controls.
    #[test]
    fn naptr_prints_like_dig() {
        let naptr =
            |order, preference, flags: &[u8], services: &[u8], regexp: &[u8], name: &str| {
                data::Naptr {
                    order,
                    preference,
                    flags: flags.to_vec(),
                    services: services.to_vec(),
                    regexp: regexp.to_vec(),
                    replacement: name.parse().expect("failed to parse the name"),
                }
            };
        let cases = [
            // an ENUM record with a regular expression and the root name
            (
                naptr(
                    100,
                    10,
                    b"u",
                    b"E2U+sip",
                    b"!^.*$!sip:info@example.com!",
                    ".",
                ),
                r#"100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" ."#,
            ),
            // a record that points to an SRV name
            (
                naptr(5, 100, b"s", b"SIPS+D2T", b"", "_sips._tcp.example.com."),
                r#"5 100 "s" "SIPS+D2T" "" _sips._tcp.example.com."#,
            ),
            // services and a regular expression with a backslash, a double
            // quote, a space, a semicolon and bytes outside printable ASCII
            (
                naptr(
                    1,
                    2,
                    b"s",
                    b"c\\d e;f\"g\x01\xff",
                    b"!^(.*)$!sip:\\1@a\"b c\x01!",
                    ".",
                ),
                r#"1 2 "s" "c\\d e;f\"g\001\255" "!^(.*)$!sip:\\1@a\"b c\001!" ."#,
            ),
            // empty strings
            (
                naptr(0, 0, b"", b"", b"", "example.com."),
                r#"0 0 "" "" "" example.com."#,
            ),
        ];
        for (naptr, printed) in cases {
            // format the record of the case and compare with dig
            assert_eq!(fmt(&naptr), printed);
        }
    }
}
