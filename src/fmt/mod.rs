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
    fmt::save::EncodedMessage,
};
use rdata::{RDataFmt, RDataFormatter};
use rsdns::records::{
    RecordSet, Type,
    data::{self, RData},
};
use std::{
    net::SocketAddr,
    time::{Duration, SystemTime},
};

pub struct Format<'a> {
    args: &'a Args,
    cnt: usize,
    json: Vec<serde_json::Value>,
}

impl<'a> Format<'a> {
    pub fn new(args: &'a Args) -> Format<'a> {
        Self {
            args,
            cnt: 0,
            json: Vec::new(),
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
            OutputFormat::Short => self.short(msg)?,
            OutputFormat::Zone | OutputFormat::ZoneRfc3597 => self.zone(msg, ns, ts, elapsed)?,
            OutputFormat::Rust => self.rust(qname, qtype, msg)?,
        };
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
                &r.msg(),
                r.nameserver(),
                r.time(),
                r.elapsed(),
            )?;
        }

        Ok(())
    }

    fn short(&self, msg: &[u8]) -> Result<()> {
        let qtype = self.args.qtype();
        match qtype {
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
            t if t.is_meta_type() => kind::INVALID_QTYPE.into(),
            _ => kind::UNSUPPORTED_QTYPE.into(),
        }
    }

    fn short_rrset<D: RData>(msg: &[u8]) -> Result<()>
    where
        RDataFmt: RDataFormatter<String, D>,
    {
        let rr_set = RecordSet::<D>::from_msg(msg)?;
        let mut buf = String::new();
        rrset::fmt_short(&mut buf, &rr_set)?;
        print!("{buf}");
        Ok(())
    }

    fn zone(
        &self,
        msg: &[u8],
        ns: Option<SocketAddr>,
        ts: Option<SystemTime>,
        elapsed: Option<Duration>,
    ) -> Result<()> {
        if self.cnt > 0 {
            println!();
        }
        zone::Output::new(self.args, msg, ns, ts, elapsed)?.print()
    }

    fn rust(&self, qname: Option<&str>, qtype: Option<Type>, msg: &[u8]) -> Result<()> {
        let name = format!("M{}", self.cnt);
        let mut buf = String::new();
        rust::fmt(&mut buf, qtype, qname, &name, msg)?;
        println!("{buf}");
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
}
