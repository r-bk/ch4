use anyhow::Result;
use rsdns::records::data;
use std::fmt::Write;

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
}
