mod edns;
mod out;
mod rdata;
mod rrset;
mod rust;
mod save;
mod zone;

//
// ----------------------------------------------------------------------
//

use crate::{
    args::{Args, OutputFormat},
    errors::{Result, kind},
    fmt::{out::Out, save::EncodedMessage},
};
pub use out::stdout;
use rdata::{RDataFmt, RDataFormatter};
use rsdns::{
    message::{RecordsSection, reader::MessageReader},
    records::{
        Class, RecordSet, Type,
        data::{self, RData},
    },
};
use std::{
    io::{StdoutLock, Write},
    net::SocketAddr,
    time::{Duration, SystemTime},
};

pub struct Format<'a> {
    args: &'a Args,
    cnt: usize,
    json: Vec<serde_json::Value>,
    out: Out<StdoutLock<'static>>,
}

impl<'a> Format<'a> {
    pub fn new(args: &'a Args) -> Format<'a> {
        Self {
            args,
            cnt: 0,
            json: Vec::new(),
            out: stdout(),
        }
    }

    pub fn add(
        &mut self,
        qname: Option<&str>,
        qtype: Option<Type>,
        msg: &[u8],
        ns: Option<SocketAddr>,
        ts: Option<SystemTime>,
        elapsed: Option<Duration>,
    ) -> Result<()> {
        match self.args.format {
            OutputFormat::Short => {
                let text = self.short(msg)?;
                self.out.write_all(text.as_bytes())?;
            }
            OutputFormat::Zone | OutputFormat::ZoneRfc3597 => self.zone(msg, ns, ts, elapsed)?,
            OutputFormat::Rust => self.rust(qname, qtype, msg)?,
        };
        self.out.flush()?;
        if self.args.has_save_path() {
            self.json
                .push(EncodedMessage::encode(msg, qname, qtype, ns, ts, elapsed)?);
        }
        self.cnt += 1;
        Ok(())
    }

    pub fn done(&mut self) -> Result<()> {
        if self.args.has_save_path() && !self.json.is_empty() {
            return EncodedMessage::save_all(&self.json, self.args.save_path.as_ref().unwrap());
        }
        Ok(())
    }

    pub fn read(&mut self) -> Result<()> {
        let read_path = self.args.read_path.as_ref().unwrap();
        let responses = EncodedMessage::load_all(read_path)?;

        for r in responses {
            self.add(
                r.qname(),
                r.qtype(),
                &r.msg()?,
                r.nameserver(),
                r.time(),
                r.elapsed(),
            )?;
        }

        Ok(())
    }

    fn short(&self, msg: &[u8]) -> Result<String> {
        let qtype = self.args.qtype();
        let mut mr = MessageReader::new(msg)?;
        mr.header()?;
        let qclass = if mr.has_questions() {
            Some(mr.the_question_ref()?.qclass)
        } else {
            None
        };
        if qclass.is_some_and(Class::is_meta_class) {
            return Err(rsdns::Error::from(rsdns::errors::kind::UNSUPPORTED_CLASS).into());
        }
        match qtype {
            Type::A if qclass == Some(Class::HS) => Self::short_hs_a(msg),
            Type::A => Self::short_rrset::<data::A>(msg),
            Type::NS => Self::short_rrset::<data::Ns>(msg),
            Type::MD => Self::short_rrset::<data::Md>(msg),
            Type::MF => Self::short_rrset::<data::Mf>(msg),
            Type::CNAME => Self::short_rrset::<data::Cname>(msg),
            Type::SOA => Self::short_rrset::<data::Soa>(msg),
            Type::MB => Self::short_rrset::<data::Mb>(msg),
            Type::MG => Self::short_rrset::<data::Mg>(msg),
            Type::MR => Self::short_rrset::<data::Mr>(msg),
            Type::NULL => Self::short_rrset::<data::Null>(msg),
            Type::WKS => Self::short_rrset::<data::Wks>(msg),
            Type::PTR => Self::short_rrset::<data::Ptr>(msg),
            Type::HINFO => Self::short_rrset::<data::Hinfo>(msg),
            Type::MINFO => Self::short_rrset::<data::Minfo>(msg),
            Type::MX => Self::short_rrset::<data::Mx>(msg),
            Type::TXT => Self::short_rrset::<data::Txt>(msg),
            Type::AAAA => Self::short_rrset::<data::Aaaa>(msg),
            Type::SRV => Self::short_rrset::<data::Srv>(msg),
            Type::SPF => Self::short_rrset::<data::Spf>(msg),
            Type::CAA => Self::short_rrset::<data::Caa>(msg),
            Type::DS => Self::short_rrset::<data::Ds>(msg),
            Type::SSHFP => Self::short_rrset::<data::Sshfp>(msg),
            Type::TLSA => Self::short_rrset::<data::Tlsa>(msg),
            Type::NAPTR => Self::short_rrset::<data::Naptr>(msg),
            Type::SVCB => Self::short_rrset::<data::Svcb>(msg),
            Type::HTTPS => Self::short_rrset::<data::Https>(msg),
            Type::DNSKEY => Self::short_rrset::<data::Dnskey>(msg),
            Type::CDNSKEY => Self::short_rrset::<data::Cdnskey>(msg),
            Type::RRSIG => Self::short_rrset::<data::Rrsig>(msg),
            Type::NSEC => Self::short_rrset::<data::Nsec>(msg),
            Type::NSEC3 => Self::short_rrset::<data::Nsec3>(msg),
            Type::NSEC3PARAM => Self::short_rrset::<data::Nsec3param>(msg),
            Type::CDS => Self::short_rrset::<data::Cds>(msg),
            Type::RP => Self::short_rrset::<data::Rp>(msg),
            Type::AFSDB => Self::short_rrset::<data::Afsdb>(msg),
            Type::KX => Self::short_rrset::<data::Kx>(msg),
            Type::PX => Self::short_rrset::<data::Px>(msg),
            Type::DNAME => Self::short_rrset::<data::Dname>(msg),
            Type::LOC => Self::short_rrset::<data::Loc>(msg),
            Type::GPOS => Self::short_rrset::<data::Gpos>(msg),
            Type::RESINFO => Self::short_rrset::<data::Resinfo>(msg),
            Type::CERT => Self::short_rrset::<data::Cert>(msg),
            Type::KEY => Self::short_rrset::<data::Key>(msg),
            Type::IPSECKEY => Self::short_rrset::<data::Ipseckey>(msg),
            Type::DHCID => Self::short_rrset::<data::Dhcid>(msg),
            Type::OPENPGPKEY => Self::short_rrset::<data::Openpgpkey>(msg),
            Type::SMIMEA => Self::short_rrset::<data::Smimea>(msg),
            Type::HIP => Self::short_rrset::<data::Hip>(msg),
            Type::URI => Self::short_rrset::<data::Uri>(msg),
            Type::NSAP => Self::short_rrset::<data::Nsap>(msg),
            Type::APL => Self::short_rrset::<data::Apl>(msg),
            Type::CSYNC => Self::short_rrset::<data::Csync>(msg),
            Type::ZONEMD => Self::short_rrset::<data::Zonemd>(msg),
            Type::DSYNC => Self::short_rrset::<data::Dsync>(msg),
            Type::NID => Self::short_rrset::<data::Nid>(msg),
            Type::L32 => Self::short_rrset::<data::L32>(msg),
            Type::L64 => Self::short_rrset::<data::L64>(msg),
            Type::LP => Self::short_rrset::<data::Lp>(msg),
            Type::EUI48 => Self::short_rrset::<data::Eui48>(msg),
            Type::EUI64 => Self::short_rrset::<data::Eui64>(msg),
            Type::X25 => Self::short_rrset::<data::X25>(msg),
            Type::ISDN => Self::short_rrset::<data::Isdn>(msg),
            Type::NINFO => Self::short_rrset::<data::Ninfo>(msg),
            Type::AVC => Self::short_rrset::<data::Avc>(msg),
            Type::WALLET => Self::short_rrset::<data::Wallet>(msg),
            Type::RT => Self::short_rrset::<data::Rt>(msg),
            Type::NSAP_PTR if qclass.is_some_and(|c| c != Class::IN) => {
                RecordSet::<data::NsapPtr>::from_msg(msg)?;
                Err(rsdns::Error::from(rsdns::errors::kind::UNSUPPORTED_CLASS).into())
            }
            Type::NSAP_PTR => Self::short_rrset::<data::NsapPtr>(msg),
            Type::TALINK => Self::short_rrset::<data::Talink>(msg),
            Type::SIG => Self::short_rrset::<data::Sig>(msg),
            Type::NXT => Self::short_rrset::<data::Nxt>(msg),
            Type::DLV => Self::short_rrset::<data::Dlv>(msg),
            Type::TA => Self::short_rrset::<data::Ta>(msg),
            Type::RKEY => Self::short_rrset::<data::Rkey>(msg),
            Type::A6 => Self::short_rrset::<data::A6>(msg),
            Type::AMTRELAY => Self::short_rrset::<data::Amtrelay>(msg),
            Type::EID => Self::short_rrset::<data::Eid>(msg),
            Type::NIMLOC => Self::short_rrset::<data::Nimloc>(msg),
            Type::ATMA => Self::short_rrset::<data::Atma>(msg),
            Type::HHIT => Self::short_rrset::<data::Hhit>(msg),
            Type::BRID => Self::short_rrset::<data::Brid>(msg),
            Type::SINK => Self::short_rrset::<data::Sink>(msg),
            Type::DOA => Self::short_rrset::<data::Doa>(msg),
            t if t.is_meta_type() => kind::INVALID_QTYPE.into(),
            _ => kind::UNSUPPORTED_QTYPE.into(),
        }
    }

    fn short_rrset<D: RData>(msg: &[u8]) -> Result<String>
    where
        RDataFmt: RDataFormatter<String, D>,
    {
        let rr_set = RecordSet::<D>::from_msg(msg)?;
        let mut buf = String::new();
        rrset::fmt_short(&mut buf, &rr_set)?;
        Ok(buf)
    }

    fn short_hs_a(msg: &[u8]) -> Result<String> {
        let rr_set = Self::hs_a_rrset(msg)?;
        let mut buf = String::new();
        rrset::fmt_short(&mut buf, &rr_set)?;
        Ok(buf)
    }

    fn hs_a_rrset(msg: &[u8]) -> Result<RecordSet<data::A>> {
        if let Err(e) = RecordSet::<data::A>::from_msg(msg)
            && e.kind() != rsdns::errors::kind::UNSUPPORTED_CLASS
        {
            return Err(e.into());
        }
        let mut mr = MessageReader::new(msg)?;
        mr.header()?;
        let mut name = mr.the_question()?.qname;
        let mut answers = Vec::new();
        while mr.has_records_in(RecordsSection::Answer) {
            let header = mr.record_header()?;
            mr.skip_record_data(header.marker())?;
            if header.rclass() == Class::HS {
                answers.push(Some(header));
            }
        }
        loop {
            let mut rr_set = RecordSet {
                name: name.clone(),
                rclass: Class::HS,
                ttl: u32::MAX,
                rdata: Vec::new(),
            };
            for answer in answers.iter_mut() {
                if let Some(h) = answer
                    && h.rtype() == Type::A
                    && *h.name() == name
                {
                    rr_set.ttl = rr_set.ttl.min(h.ttl());
                    rr_set.rdata.push(mr.record_data_at::<data::A>(h.marker())?);
                    answer.take();
                }
            }
            if !rr_set.rdata.is_empty() {
                return Ok(rr_set);
            }
            let cname = answers.iter_mut().find(|a| {
                a.as_ref()
                    .is_some_and(|h| h.rtype() == Type::CNAME && *h.name() == name)
            });
            let Some(header) = cname.and_then(Option::take) else {
                return Err(rsdns::errors::Error::from(rsdns::errors::kind::NO_ANSWER).into());
            };
            name = mr.record_data_at::<data::Cname>(header.marker())?.cname;
        }
    }

    fn zone(
        &mut self,
        msg: &[u8],
        ns: Option<SocketAddr>,
        ts: Option<SystemTime>,
        elapsed: Option<Duration>,
    ) -> Result<()> {
        if self.cnt > 0 {
            writeln!(self.out)?;
        }
        zone::Output::new(self.args, msg, ns, ts, elapsed)?.print(&mut self.out)
    }

    fn rust(&mut self, qname: Option<&str>, qtype: Option<Type>, msg: &[u8]) -> Result<()> {
        let name = format!("M{}", self.cnt);
        let mut buf = String::new();
        rust::fmt(&mut buf, qtype, qname, &name, msg)?;
        writeln!(self.out, "{buf}")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    // Builds the response to a query for example. AAAA of class class, with
    // one AAAA record of that class.
    fn aaaa_response(class: &[u8; 2]) -> Vec<u8> {
        let mut msg = Vec::new();
        // header: id 0, response with rd and ra, one question, one answer
        msg.extend_from_slice(b"\x00\x00\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00");
        // question: example. AAAA of class class
        msg.extend_from_slice(b"\x07example\x00\x00\x1c");
        msg.extend_from_slice(class);
        // answer: a pointer to example., AAAA of class class, TTL 300,
        // 2001:db8::1
        msg.extend_from_slice(b"\xc0\x0c\x00\x1c");
        msg.extend_from_slice(class);
        msg.extend_from_slice(b"\x00\x00\x01\x2c\x00\x10");
        msg.extend_from_slice(b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01");
        msg
    }

    // Builds the response to a query for example. A of class HS, with the
    // response code rcode and the answer records records.
    fn hs_a_response(rcode: u8, records: &[&[u8]]) -> Vec<u8> {
        let mut msg = Vec::new();
        // header: id 0, response with rd, ra and rcode, one question and the
        // answers
        msg.extend_from_slice(b"\x00\x00\x81");
        msg.push(0x80 | rcode);
        msg.extend_from_slice(b"\x00\x01\x00");
        msg.push(records.len() as u8);
        msg.extend_from_slice(b"\x00\x00\x00\x00");
        // question: example. A of class HS
        msg.extend_from_slice(b"\x07example\x00\x00\x01\x00\x04");
        for record in records {
            msg.extend_from_slice(record);
        }
        msg
    }

    // Exercises the A records of class HS, which rsdns reads in class IN
    // alone, while dig reads them in class HS too. Simulates a response whose
    // question name is an alias of www.example., which holds two A records of
    // class HS and one of class IN, a response with NXDOMAIN, and a response
    // without an A record.
    #[test]
    fn hs_a_rrset_follows_the_cname() {
        // example. CNAME www.example. of class HS, its rdata at offset 37
        let cname: &[u8] = b"\xc0\x0c\x00\x05\x00\x04\x00\x00\x01\x2c\x00\x06\x03www\xc0\x0c";
        // www.example. A 192.0.2.1 of class HS and TTL 300
        let a1: &[u8] = b"\xc0\x25\x00\x01\x00\x04\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x01";
        // www.example. A 192.0.2.2 of class IN
        let a2: &[u8] = b"\xc0\x25\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x02";
        // www.example. A 192.0.2.3 of class HS and TTL 60
        let a3: &[u8] = b"\xc0\x25\x00\x01\x00\x04\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x03";

        // the A records of class HS at the end of the chain make the set
        let rr_set = Format::hs_a_rrset(&hs_a_response(0, &[cname, a1, a2, a3]))
            .expect("failed to read the A records");
        assert_eq!(rr_set.name.to_string(), "www.example.");
        assert_eq!(rr_set.rclass, Class::HS);
        assert_eq!(rr_set.ttl, 60);
        let addresses: Vec<String> = rr_set.rdata.iter().map(|a| a.address.to_string()).collect();
        assert_eq!(addresses, ["192.0.2.1", "192.0.2.3"]);

        // NXDOMAIN fails as for any other type
        let err = Format::hs_a_rrset(&hs_a_response(3, &[])).err();
        assert_eq!(
            err.map(|e| e.to_string()).as_deref(),
            Some("bad response code: NXDOMAIN")
        );

        // an alias without an A record of class HS fails
        let err = Format::hs_a_rrset(&hs_a_response(0, &[cname, a2])).err();
        assert_eq!(
            err.map(|e| e.to_string()).as_deref(),
            Some("message contains no records that answer the query")
        );
    }

    // Exercises +short on a type whose data dig reads in class IN alone,
    // which ch4 prints in the generic form in another class, and rsdns reads
    // in class IN alone, so that +short fails on it in another class, after
    // it checks the response code. Simulates the responses to queries for
    // AAAA records of the classes IN and CH, and a refused query of class CH.
    #[test]
    fn short_fails_on_class_in_type_of_other_class() {
        let mut args = Args::try_parse_from(["ch4"]).expect("failed to parse the arguments");
        args.qtype = Some(Type::AAAA);
        let format = Format::new(&args);

        // the AAAA record of class IN prints
        assert!(format.short(&aaaa_response(b"\x00\x01")).is_ok());

        // the AAAA record of class CH fails
        let err = format.short(&aaaa_response(b"\x00\x03")).err();
        assert_eq!(
            err.map(|e| e.to_string()).as_deref(),
            Some("class is not supported")
        );

        // the refusal of a query of class CH fails on its response code
        let mut refused = aaaa_response(b"\x00\x03");
        refused[3] = 0x85;
        let err = format.short(&refused).err();
        assert_eq!(
            err.map(|e| e.to_string()).as_deref(),
            Some("bad response code: REFUSED")
        );
    }

    // Exercises +short on NSAP-PTR, which rsdns reads in every class, while
    // dig reads it in class IN alone and ch4 prints it in the generic form
    // in another class, so that +short fails on it in another class, after
    // it checks the response code. Simulates the responses to queries for
    // NSAP-PTR records of the classes IN and CH, and a refused query of
    // class CH.
    #[test]
    fn short_fails_on_nsap_ptr_of_other_class() {
        let mut args = Args::try_parse_from(["ch4"]).expect("failed to parse the arguments");
        args.qtype = Some(Type::NSAP_PTR);
        let format = Format::new(&args);
        let response = |rcode: u8, class: &[u8; 2]| {
            let mut msg = Vec::new();
            // header: id 0, response with rd and ra and the response code
            // rcode, one question, one answer
            msg.extend_from_slice(b"\x00\x00\x81");
            msg.push(0x80 | rcode);
            msg.extend_from_slice(b"\x00\x01\x00\x01\x00\x00\x00\x00");
            // question: example. NSAP-PTR of class class
            msg.extend_from_slice(b"\x07example\x00\x00\x17");
            msg.extend_from_slice(class);
            // answer: a pointer to example., NSAP-PTR of class class, TTL
            // 300, host.
            msg.extend_from_slice(b"\xc0\x0c\x00\x17");
            msg.extend_from_slice(class);
            msg.extend_from_slice(b"\x00\x00\x01\x2c\x00\x06\x04host\x00");
            msg
        };

        // the NSAP-PTR record of class IN prints
        assert!(format.short(&response(0, b"\x00\x01")).is_ok());

        // the NSAP-PTR record of class CH fails
        let err = format.short(&response(0, b"\x00\x03")).err();
        assert_eq!(
            err.map(|e| e.to_string()).as_deref(),
            Some("class is not supported")
        );

        // the refusal of a query of class CH fails on its response code
        let err = format.short(&response(5, b"\x00\x03")).err();
        assert_eq!(
            err.map(|e| e.to_string()).as_deref(),
            Some("bad response code: REFUSED")
        );
    }

    // Exercises +short on a query of a meta class, ANY or NONE, whose class
    // no record carries, so that +short fails on it rather than look for
    // records of that class. Simulates the responses to queries for AAAA
    // records of the classes ANY and NONE.
    #[test]
    fn short_fails_on_meta_class() {
        let mut args = Args::try_parse_from(["ch4"]).expect("failed to parse the arguments");
        args.qtype = Some(Type::AAAA);
        let format = Format::new(&args);

        for class in [b"\x00\xff", b"\x00\xfe"] {
            // the response to a query of the meta class fails
            let err = format.short(&aaaa_response(class)).err();
            assert_eq!(
                err.map(|e| e.to_string()).as_deref(),
                Some("class is not supported")
            );
        }
    }
}
