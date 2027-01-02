use crate::{errors::Result, fmt::zone::ClassName};
use rsdns::{
    message::reader::MessageReader,
    records::{Class, Type},
};
use std::fmt::Write;

const CHUNK_LEN: usize = 12;

#[inline]
fn is_ascii_printable(b: &u8) -> bool {
    (0x20..=0x7E).contains(b)
}

fn question_class(msg: &[u8]) -> Option<Class> {
    let mut mr = MessageReader::new(msg).ok()?;
    mr.header().ok()?;
    if !mr.has_questions() {
        return None;
    }
    mr.the_question_ref().ok().map(|q| q.qclass)
}

fn write_qname<W: Write>(w: &mut W, qname: &str) -> Result<()> {
    for b in qname.bytes() {
        if is_ascii_printable(&b) {
            w.write_char(b as char)?;
        } else {
            write!(w, "\\{b:03}")?;
        }
    }
    Ok(())
}

pub fn fmt<W: Write>(
    w: &mut W,
    qtype: Option<Type>,
    qname: Option<&str>,
    name: &str,
    msg: &[u8],
) -> Result<()> {
    if let (Some(qt), Some(qn)) = (qtype, qname) {
        write!(w, "// {qt} ")?;
        write_qname(w, qn)?;
        match question_class(msg) {
            Some(qc) if qc != Class::IN => writeln!(w, " {}", ClassName(qc))?,
            _ => writeln!(w)?,
        }
    }

    writeln!(w, "#[rustfmt::skip]")?;
    writeln!(w, "const {}: [u8; {}] = [", name, msg.len())?;

    let chunks = msg.chunks(CHUNK_LEN);
    let mut max_chunk_len = 0;

    for (index, chunk) in chunks.enumerate() {
        let len = chunk.len();
        max_chunk_len = max_chunk_len.max(len);

        //
        // chunk bytes as hex literals
        //
        for (i, b) in chunk.iter().enumerate() {
            let pfx = if i == 0 { "    " } else { " " };
            write!(w, "{pfx}{b:#04x?},")?;
        }

        //
        // fill the last, possibly shorter, line
        //
        if len < max_chunk_len {
            write!(w, " /*")?;
            let n_spaces = (max_chunk_len - len) * 6 - 4 - 1;
            for _ in 0..n_spaces {
                write!(w, " ")?;
            }
            write!(w, "*/")?;
        }

        //
        // visual comment
        //
        write!(w, " // |")?;
        for b in chunk {
            let c = if is_ascii_printable(b) {
                std::str::from_utf8(std::slice::from_ref(b)).unwrap()
            } else {
                "."
            };
            write!(w, "{c}")?;
        }

        writeln!(w, "| {}", (index * CHUNK_LEN))?;
    }

    writeln!(w, "];")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Builds the response to a query for version.bind. TXT of class class,
    // without records.
    fn response(class: &[u8; 2]) -> Vec<u8> {
        let mut msg = Vec::new();
        // header: id 0, a response, one question, no records
        msg.extend_from_slice(b"\x00\x00\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00");
        // question: version.bind. TXT of class class
        msg.extend_from_slice(b"\x07version\x04bind\x00\x00\x10");
        msg.extend_from_slice(class);
        msg
    }

    // Exercises the comment that heads the array, which names the query type
    // and name, and the class of the question unless it is IN. Simulates the
    // responses to queries of the classes IN, CH and 0, and a message too
    // short to hold a question.
    #[test]
    fn header_names_the_class() {
        let cases = [
            (response(b"\x00\x01"), "// TXT version.bind"),
            (response(b"\x00\x03"), "// TXT version.bind CH"),
            (response(b"\x00\x00"), "// TXT version.bind RESERVED0"),
            (b"\x00\x00".to_vec(), "// TXT version.bind"),
        ];
        for (msg, header) in cases {
            // format the message and compare the first line of the output
            let mut s = String::new();
            fmt(&mut s, Some(Type::TXT), Some("version.bind"), "M0", &msg)
                .expect("failed to format the message");
            assert_eq!(s.lines().next(), Some(header));
        }
    }

    // Exercises the query name in the comment that heads the array, which
    // keeps printable ASCII as it is and escapes every other byte, so that
    // the name stays on the line of the comment and sends no control sequence
    // to the terminal. Simulates the query names that a file of --read may
    // hold: a plain one, ones with escapes, an escaped space included, and
    // ones with a line break, an escape character and a non-ASCII letter.
    #[test]
    fn header_escapes_the_name() {
        let cases = [
            ("version.bind", "// TXT version.bind"),
            ("a\\.b\\000.bind", "// TXT a\\.b\\000.bind"),
            ("a\\ b.bind", "// TXT a\\ b.bind"),
            ("a\nfn main() {}", "// TXT a\\010fn main() {}"),
            ("a\x1b[2J.bind", "// TXT a\\027[2J.bind"),
            ("b\u{fc}cher.de", "// TXT b\\195\\188cher.de"),
        ];
        for (qname, header) in cases {
            // format the message and compare the first line of the output
            let mut s = String::new();
            fmt(
                &mut s,
                Some(Type::TXT),
                Some(qname),
                "M0",
                &response(b"\x00\x01"),
            )
            .expect("failed to format the message");
            assert_eq!(s.lines().next(), Some(header));
        }
    }
}
