use crate::errors::Result;
use rsdns::records::EdnsOption;
use std::fmt::Write;

pub fn write_option<W: Write>(w: &mut W, option: EdnsOption<'_>) -> Result<()> {
    match option.code.name() {
        Some(name) => write!(w, "; {name}:")?,
        None => write!(w, "; OPT={}:", option.code)?,
    }
    write_generic(w, option.data)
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
    use rsdns::records::EdnsOptionCode;

    // Prints an option as the pseudosection does.
    fn print(code: EdnsOptionCode, data: &[u8]) -> String {
        let mut output = String::new();
        write_option(&mut output, EdnsOption { code, data }).expect("failed to print the option");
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
}
