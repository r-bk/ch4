use crate::{
    args::Args,
    errors::{Result, kind},
    fmt::{
        edns::write_option,
        rdata::{RDataFmt, RDataFormatter, is_printed_in, write_generic},
    },
};
use jiff::{ZonedDateTime, fmt::rfc2822};
use rsdns::{
    message::{Header, RCode, RecordsSection, reader::MessageReader},
    records::{Class, EdnsOptions, Opt, Type, data::*},
};
use std::{
    fmt::{self, Display, Write},
    io,
    net::SocketAddr,
    time::{Duration, SystemTime},
};

const DOMAIN_NAME_WIDTH: usize = 24;
const QCLASS_WIDTH: usize = 7;
const QTYPE_WIDTH: usize = 7;
const TTL_WIDTH: usize = 7;

#[derive(Debug, Default, Copy, Clone)]
struct Sizes {
    name: usize,
    ttl: usize,
    rclass: usize,
    rtype: usize,
    rdlen: usize,
}

pub(super) struct ClassName(pub(super) Class);

impl Display for ClassName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.value() {
            0 => f.pad("RESERVED0"),
            _ => self.0.fmt(f),
        }
    }
}

#[allow(dead_code)]
pub struct Output<'a, 'b> {
    args: &'a Args,
    msg: &'b [u8],
    ns: Option<SocketAddr>,
    ts: Option<SystemTime>,
    elapsed: Option<Duration>,
    sizes: Sizes,
    opt: Option<(Opt, EdnsOptions<'b>)>,
}

macro_rules! fmt_size {
    ($itm:expr, $buf:ident) => {{
        $buf.clear();
        write!(&mut $buf, "{}", $itm)?;
        $buf.len()
    }};
}

impl<'a, 'b> Output<'a, 'b> {
    pub fn new(
        args: &'a Args,
        msg: &'b [u8],
        ns: Option<SocketAddr>,
        ts: Option<SystemTime>,
        elapsed: Option<Duration>,
    ) -> Result<Self> {
        let (sizes, opt) = Self::scan_message(msg)?;
        Ok(Self {
            args,
            msg,
            ns,
            ts,
            elapsed,
            sizes,
            opt,
        })
    }

    fn scan_message(msg: &[u8]) -> Result<(Sizes, Option<(Opt, EdnsOptions<'_>)>)> {
        let mut sizes = Sizes::default();
        let mut opt = None;
        let mut buf = String::new();
        let mut mr = MessageReader::new(msg)?;
        mr.header()?;
        if mr.has_questions() {
            let q = mr.the_question()?;
            sizes.name = sizes.name.max(q.qname.text_len());
            sizes.rclass = sizes.rclass.max(fmt_size!(ClassName(q.qclass), buf));
            sizes.rtype = sizes.rtype.max(fmt_size!(q.qtype, buf));
        }

        while mr.has_records() {
            let header = mr.record_header()?;

            if header.section() == RecordsSection::Additional && header.rtype() == Type::OPT {
                if opt.is_some() {
                    return kind::MANY_OPT_RECORDS.into();
                }
                let options = mr.edns_options_at(header.marker())?;
                opt = Some((mr.opt_record(header.marker())?, options));
            } else {
                sizes.name = sizes.name.max(header.name().text_len());
                sizes.rclass = sizes.rclass.max(fmt_size!(ClassName(header.rclass()), buf));
                sizes.rtype = sizes.rtype.max(fmt_size!(header.rtype(), buf));
                sizes.ttl = sizes.ttl.max(fmt_size!(header.ttl(), buf));
                sizes.rdlen = sizes.rdlen.max(fmt_size!(header.rdlen(), buf));

                mr.skip_record_data(header.marker())?;
            }
        }

        sizes.name = DOMAIN_NAME_WIDTH.max(sizes.name + 2);
        sizes.rtype = QTYPE_WIDTH.max(sizes.rtype + 1);
        sizes.rclass = QCLASS_WIDTH.max(sizes.rclass + 1);
        sizes.ttl = TTL_WIDTH.max(sizes.ttl + 1);

        Ok((sizes, opt))
    }

    pub fn print<W: io::Write>(&self, out: &mut W) -> Result<()> {
        if MessageReader::new(self.msg)?.header()?.qd_count == 0 {
            writeln!(out, ";; missing question section")?;
        }
        self.print_header(out)?;
        self.print_message(out)?;
        self.print_footer(out)?;
        Ok(())
    }

    fn print_message<W: io::Write>(&self, out: &mut W) -> Result<()> {
        let mut mr = MessageReader::new(self.msg)?;
        let header = mr.header()?;
        writeln!(out, "{}", self.format_response_header(&header)?)?;
        if self.opt.is_some() {
            write!(out, "{}", self.format_opt()?)?;
        }
        if header.qd_count == 0 {
            let records = self.format_records(&mut mr, &header)?;
            if let Some(records) = records.strip_prefix('\n') {
                writeln!(out, "{records}")?;
            }
        } else {
            writeln!(out, "{}", self.format_question(&mut mr)?)?;
            writeln!(out, "{}", self.format_records(&mut mr, &header)?)?;
        }
        Ok(())
    }

    fn format_response_header(&self, header: &Header) -> Result<String> {
        let mut output = String::new();
        let status = if let Some((ref o, _)) = self.opt {
            RCode::extended(header.flags.response_code(), o.rcode_extension())
        } else {
            header.flags.response_code()
        };
        writeln!(
            &mut output,
            ";; ->>HEADER<<- opcode: {}, status: {}, id: {}",
            header.flags.opcode(),
            status,
            header.id,
        )?;
        writeln!(
            &mut output,
            ";; flags: {}; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}",
            Self::format_flags(header),
            header.qd_count,
            header.an_count,
            header.ns_count,
            header.ar_count,
        )?;
        Ok(output)
    }

    fn format_question(&self, mr: &mut MessageReader) -> Result<String> {
        let mut output = String::new();
        writeln!(&mut output, ";; QUESTION SECTION:")?;

        while mr.has_questions() {
            let q = mr.question()?;
            write!(
                &mut output,
                ";{:dn_width$}{:ttl_width$}{:qc_width$}{:qt_width$}",
                q.qname,
                " ",
                ClassName(q.qclass),
                q.qtype,
                dn_width = self.sizes.name - 1,
                ttl_width = self.sizes.ttl,
                qc_width = self.sizes.rclass,
                qt_width = self.sizes.rtype,
            )?;
        }
        Ok(output)
    }

    fn format_records(&self, mr: &mut MessageReader, header: &Header) -> Result<String> {
        let mut output = String::new();
        let mut section = None;

        while mr.has_records() {
            let rec_header = mr.record_header()?;
            let sec = rec_header.section();

            if section != Some(sec) {
                section = Some(sec);
                if sec != RecordsSection::Additional || self.opt.is_none() || header.ar_count > 1 {
                    writeln!(&mut output, "\n;; {} SECTION:", sec.to_str().to_uppercase())?;
                }
            }

            if sec == RecordsSection::Additional && rec_header.rtype() == Type::OPT {
                mr.skip_record_data(rec_header.marker())?;
                continue;
            }

            write!(
                &mut output,
                "{:dn_width$}{:<ttl_width$}{:qc_width$}{:qt_width$}",
                rec_header.name(),
                rec_header.ttl(),
                ClassName(rec_header.rclass()),
                rec_header.rtype(),
                dn_width = self.sizes.name,
                ttl_width = self.sizes.ttl,
                qc_width = self.sizes.rclass,
                qt_width = self.sizes.rtype,
            )?;

            if !self.args.format.is_rfc3597()
                && !is_printed_in(rec_header.rtype(), rec_header.rclass())
            {
                let bytes = mr.record_data_bytes(rec_header.marker())?;
                write_generic(&mut output, bytes)?;
                writeln!(&mut output)?;
                continue;
            }

            let rtype = if self.args.format.is_rfc3597() {
                Type::ANY // use a type that forces RFC 3597 below
            } else {
                rec_header.rtype()
            };

            match rtype {
                Type::A => {
                    let a = mr.record_data::<A>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &a)?;
                }
                Type::AAAA => {
                    let aaaa = mr.record_data::<Aaaa>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &aaaa)?;
                }
                Type::CNAME => {
                    let cname = mr.record_data::<Cname>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &cname)?;
                }
                Type::NS => {
                    let ns = mr.record_data::<Ns>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &ns)?;
                }
                Type::SOA => {
                    let soa = mr.record_data::<Soa>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &soa)?;
                }
                Type::PTR => {
                    let ptr = mr.record_data::<Ptr>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &ptr)?;
                }
                Type::MX => {
                    let mx = mr.record_data::<Mx>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &mx)?;
                }
                Type::TXT => {
                    let txt = mr.record_data::<Txt>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &txt)?;
                }
                Type::HINFO => {
                    let hinfo = mr.record_data::<Hinfo>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &hinfo)?;
                }
                Type::SRV => {
                    let srv = mr.record_data::<Srv>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &srv)?;
                }
                Type::SPF => {
                    let spf = mr.record_data::<Spf>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &spf)?;
                }
                Type::CAA => {
                    let caa = mr.record_data::<Caa>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &caa)?;
                }
                Type::DS => {
                    let ds = mr.record_data::<Ds>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &ds)?;
                }
                Type::SSHFP => {
                    let sshfp = mr.record_data::<Sshfp>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &sshfp)?;
                }
                Type::TLSA => {
                    let tlsa = mr.record_data::<Tlsa>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &tlsa)?;
                }
                Type::NAPTR => {
                    let naptr = mr.record_data::<Naptr>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &naptr)?;
                }
                Type::SVCB => {
                    let svcb = mr.record_data::<Svcb>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &svcb)?;
                }
                Type::HTTPS => {
                    let https = mr.record_data::<Https>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &https)?;
                }
                Type::DNSKEY => {
                    let dnskey = mr.record_data::<Dnskey>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &dnskey)?;
                }
                Type::CDNSKEY => {
                    let cdnskey = mr.record_data::<Cdnskey>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &cdnskey)?;
                }
                Type::RRSIG => {
                    let rrsig = mr.record_data::<Rrsig>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &rrsig)?;
                }
                Type::NSEC => {
                    let nsec = mr.record_data::<Nsec>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &nsec)?;
                }
                Type::NSEC3 => {
                    let nsec3 = mr.record_data::<Nsec3>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &nsec3)?;
                }
                Type::NSEC3PARAM => {
                    let nsec3param = mr.record_data::<Nsec3param>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &nsec3param)?;
                }
                Type::CDS => {
                    let cds = mr.record_data::<Cds>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &cds)?;
                }
                Type::RP => {
                    let rp = mr.record_data::<Rp>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &rp)?;
                }
                Type::AFSDB => {
                    let afsdb = mr.record_data::<Afsdb>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &afsdb)?;
                }
                Type::KX => {
                    let kx = mr.record_data::<Kx>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &kx)?;
                }
                Type::PX => {
                    let px = mr.record_data::<Px>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &px)?;
                }
                Type::DNAME => {
                    let dname = mr.record_data::<Dname>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &dname)?;
                }
                Type::LOC => {
                    if mr
                        .record_data_bytes_at(rec_header.marker())?
                        .first()
                        .is_some_and(|&version| version != 0)
                    {
                        let bytes = mr.record_data_bytes(rec_header.marker())?;
                        write_generic(&mut output, bytes)?;
                    } else {
                        let loc = mr.record_data::<Loc>(rec_header.marker())?;
                        RDataFmt::fmt(&mut output, &loc)?;
                    }
                }
                Type::GPOS => {
                    let gpos = mr.record_data::<Gpos>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &gpos)?;
                }
                Type::RESINFO => {
                    let resinfo = mr.record_data::<Resinfo>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &resinfo)?;
                }
                Type::CERT => {
                    let cert = mr.record_data::<Cert>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &cert)?;
                }
                Type::KEY => {
                    let key = mr.record_data::<Key>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &key)?;
                }
                Type::IPSECKEY => {
                    let ipseckey = mr.record_data::<Ipseckey>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &ipseckey)?;
                }
                Type::DHCID => {
                    let dhcid = mr.record_data::<Dhcid>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &dhcid)?;
                }
                Type::OPENPGPKEY => {
                    let openpgpkey = mr.record_data::<Openpgpkey>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &openpgpkey)?;
                }
                Type::SMIMEA => {
                    let smimea = mr.record_data::<Smimea>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &smimea)?;
                }
                Type::HIP => {
                    let hip = mr.record_data::<Hip>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &hip)?;
                }
                Type::URI => {
                    let uri = mr.record_data::<Uri>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &uri)?;
                }
                Type::NSAP => {
                    let nsap = mr.record_data::<Nsap>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &nsap)?;
                }
                Type::APL => {
                    let apl = mr.record_data::<Apl>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &apl)?;
                }
                Type::CSYNC => {
                    let csync = mr.record_data::<Csync>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &csync)?;
                }
                Type::ZONEMD => {
                    let zonemd = mr.record_data::<Zonemd>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &zonemd)?;
                }
                Type::DSYNC => {
                    let dsync = mr.record_data::<Dsync>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &dsync)?;
                }
                Type::NID => {
                    let nid = mr.record_data::<Nid>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &nid)?;
                }
                Type::L32 => {
                    let l32 = mr.record_data::<L32>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &l32)?;
                }
                Type::L64 => {
                    let l64 = mr.record_data::<L64>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &l64)?;
                }
                Type::LP => {
                    let lp = mr.record_data::<Lp>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &lp)?;
                }
                Type::EUI48 => {
                    let eui48 = mr.record_data::<Eui48>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &eui48)?;
                }
                Type::EUI64 => {
                    let eui64 = mr.record_data::<Eui64>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &eui64)?;
                }
                Type::MD => {
                    let md = mr.record_data::<Md>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &md)?;
                }
                Type::MF => {
                    let mf = mr.record_data::<Mf>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &mf)?;
                }
                Type::MB => {
                    let mb = mr.record_data::<Mb>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &mb)?;
                }
                Type::MG => {
                    let mg = mr.record_data::<Mg>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &mg)?;
                }
                Type::MR => {
                    let rename = mr.record_data::<Mr>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &rename)?;
                }
                Type::MINFO => {
                    let minfo = mr.record_data::<Minfo>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &minfo)?;
                }
                Type::NULL => {
                    let null = mr.record_data::<Null>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &null)?;
                }
                Type::WKS => {
                    let wks = mr.record_data::<Wks>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &wks)?;
                }
                Type::X25 => {
                    let x25 = mr.record_data::<X25>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &x25)?;
                }
                Type::ISDN => {
                    let isdn = mr.record_data::<Isdn>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &isdn)?;
                }
                Type::NINFO => {
                    let ninfo = mr.record_data::<Ninfo>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &ninfo)?;
                }
                Type::AVC => {
                    let avc = mr.record_data::<Avc>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &avc)?;
                }
                Type::WALLET => {
                    let wallet = mr.record_data::<Wallet>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &wallet)?;
                }
                Type::RT => {
                    let rt = mr.record_data::<Rt>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &rt)?;
                }
                Type::NSAP_PTR => {
                    let nsap_ptr = mr.record_data::<NsapPtr>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &nsap_ptr)?;
                }
                Type::TALINK => {
                    let talink = mr.record_data::<Talink>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &talink)?;
                }
                Type::SIG => {
                    let sig = mr.record_data::<Sig>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &sig)?;
                }
                Type::NXT => {
                    let nxt = mr.record_data::<Nxt>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &nxt)?;
                }
                Type::DLV => {
                    let dlv = mr.record_data::<Dlv>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &dlv)?;
                }
                Type::TA => {
                    let ta = mr.record_data::<Ta>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &ta)?;
                }
                Type::RKEY => {
                    let rkey = mr.record_data::<Rkey>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &rkey)?;
                }
                Type::A6 => {
                    let a6 = mr.record_data::<A6>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &a6)?;
                }
                Type::AMTRELAY => {
                    let amtrelay = mr.record_data::<Amtrelay>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &amtrelay)?;
                }
                Type::EID => {
                    let eid = mr.record_data::<Eid>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &eid)?;
                }
                Type::NIMLOC => {
                    let nimloc = mr.record_data::<Nimloc>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &nimloc)?;
                }
                Type::ATMA => {
                    if matches!(
                        mr.record_data_bytes_at(rec_header.marker())?,
                        [format, _, ..] if *format > 1
                    ) {
                        let bytes = mr.record_data_bytes(rec_header.marker())?;
                        write_generic(&mut output, bytes)?;
                    } else {
                        let atma = mr.record_data::<Atma>(rec_header.marker())?;
                        RDataFmt::fmt(&mut output, &atma)?;
                    }
                }
                Type::HHIT => {
                    let hhit = mr.record_data::<Hhit>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &hhit)?;
                }
                Type::BRID => {
                    let brid = mr.record_data::<Brid>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &brid)?;
                }
                Type::SINK => {
                    let sink = mr.record_data::<Sink>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &sink)?;
                }
                Type::DOA => {
                    let doa = mr.record_data::<Doa>(rec_header.marker())?;
                    RDataFmt::fmt(&mut output, &doa)?;
                }
                _ => {
                    let bytes = mr.record_data_bytes(rec_header.marker())?;
                    write!(&mut output, "{}", self.format_rfc_3597(bytes)?)?;
                }
            }

            writeln!(&mut output)?;
        }

        Ok(output)
    }

    fn format_flags(header: &Header) -> String {
        let mut flags_str = Vec::new();

        if header.flags.message_type().is_response() {
            flags_str.push("qr");
        }
        if header.flags.authoritative_answer() {
            flags_str.push("aa");
        }
        if header.flags.truncated() {
            flags_str.push("tc");
        }
        if header.flags.recursion_desired() {
            flags_str.push("rd");
        }
        if header.flags.recursion_available() {
            flags_str.push("ra");
        }
        if header.flags.authentic_data() {
            flags_str.push("ad");
        }
        if header.flags.checking_disabled() {
            flags_str.push("cd");
        }

        flags_str.join(" ")
    }

    fn format_rfc_3597(&self, d: &[u8]) -> Result<String> {
        let mut output = String::new();

        write!(
            &mut output,
            "\\# {:<rdlen$}",
            d.len(),
            rdlen = self.sizes.rdlen
        )?;

        for chunk in d.chunks(4) {
            write!(&mut output, " ")?;
            for b in chunk {
                write!(&mut output, "{:02x}", *b)?;
            }
        }

        Ok(output)
    }

    fn print_header<W: io::Write>(&self, out: &mut W) -> Result<()> {
        writeln!(
            out,
            "; <<>> ch4 {} <<>> {}",
            env!("CH4_VERSION"),
            self.args.cmd_line()
        )?;
        Ok(())
    }

    fn format_opt(&self) -> Result<String> {
        let mut output = String::new();

        if let Some((ref opt, ref options)) = self.opt {
            let mut flags = String::new();
            if opt.dnssec_ok() {
                flags.push_str(" do");
            }
            if opt.compact_answers_ok() {
                flags.push_str(" co");
            }
            writeln!(&mut output, ";; OPT PSEUDOSECTION:")?;
            writeln!(
                &mut output,
                "; EDNS: version: {}, flags:{}; udp: {}",
                opt.version(),
                flags,
                opt.udp_payload_size(),
            )?;
            for option in options.clone() {
                write_option(&mut output, option?, self.args.cookies_checked())?;
                output.push('\n');
            }
            Ok(output)
        } else {
            kind::NO_OPT_RECORD.into()
        }
    }

    fn print_footer<W: io::Write>(&self, out: &mut W) -> Result<()> {
        if let Some(elapsed) = self.elapsed {
            writeln!(out, ";; Query time: {elapsed:?}")?;
        }
        if let Some(ns) = self.ns {
            writeln!(out, ";; SERVER: {ns}")?;
        }
        if let Some(ts) = self.ts {
            let when = ZonedDateTime::try_from(ts)
                .and_then(|zdt| rfc2822::to_string(&zdt))
                .expect("failed to format the query time");
            writeln!(out, ";; WHEN: {when}")?;
        }
        writeln!(out, ";; MSG SIZE rcvd: {}", self.msg.len())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    const PLAIN: &[u8] = b"\x07example\x00";
    const ESCAPED: &[u8] = b"\x07a.b c\x00\"\x07example\x00";

    // Builds a response with one question for qname and one A record owned by
    // owner.
    fn response(qname: &[u8], owner: &[u8]) -> Vec<u8> {
        let mut msg = Vec::new();
        // header: id 0, response with rd and ra, one question, one answer
        msg.extend_from_slice(b"\x00\x00\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00");
        // question: qname IN A
        msg.extend_from_slice(qname);
        msg.extend_from_slice(b"\x00\x01\x00\x01");
        // answer: owner A IN, TTL 300, 192.0.2.1
        msg.extend_from_slice(owner);
        msg.extend_from_slice(b"\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x01");
        msg
    }

    // Exercises the width of the name column, which must fit a name printed
    // with escapes. Simulates a name that holds a dot, a space, a zero byte
    // and a double quote inside one label, first as the question name and
    // then as the owner name of a record.
    #[test]
    fn name_width_fits_escaped_name() {
        // the escaped name prints as below, followed by two columns of space
        let printed = r#"a\.b\032c\000\".example."#;
        for (qname, owner) in [(ESCAPED, PLAIN), (PLAIN, ESCAPED)] {
            // compute the column widths of the response
            let (sizes, _) =
                Output::scan_message(&response(qname, owner)).expect("failed to scan the message");
            assert_eq!(sizes.name, printed.len() + 2);
        }
    }

    // Exercises the column widths of a response without a question, which
    // takes them from its records alone, and of one with two questions, which
    // is an error. Simulates the FORMERR that systemd-resolved sends with the
    // header alone, a response with a record and no question, and a response
    // that repeats the question.
    #[test]
    fn scan_reads_no_question_or_one() {
        // a FORMERR with the header alone scans to the least widths
        let (sizes, opt) =
            Output::scan_message(b"\x00\x00\x81\x81\x00\x00\x00\x00\x00\x00\x00\x00")
                .expect("failed to scan the message");
        assert_eq!(sizes.name, DOMAIN_NAME_WIDTH);
        assert_eq!(sizes.rtype, QTYPE_WIDTH);
        assert!(opt.is_none());

        // a response with a record and no question takes the name column from
        // the owner of the record
        let mut msg = response(PLAIN, ESCAPED);
        msg[5] = 0;
        msg.drain(12..12 + PLAIN.len() + 4);
        let (sizes, _) = Output::scan_message(&msg).expect("failed to scan the message");
        assert_eq!(sizes.name, r#"a\.b\032c\000\".example."#.len() + 2);

        // the response to example. A with the question twice fails
        let mut msg = response(PLAIN, PLAIN);
        msg[5] = 2;
        msg.splice(12..12, b"\x07example\x00\x00\x01\x00\x01".iter().copied());
        let err = Output::scan_message(&msg).err().map(|e| e.to_string());
        assert_eq!(err.as_deref(), Some("unexpected questions count"));
    }

    // Exercises a response with a second OPT record, which RFC 6891 forbids
    // and dig refuses. Simulates a response with an OPT record without
    // options, followed by one with a COOKIE option.
    #[test]
    fn scan_refuses_second_opt() {
        // a response to example. A with two OPT records, the second with a
        // COOKIE option of 16 octets
        let mut msg = response(PLAIN, PLAIN);
        msg[11] = 2;
        msg.extend_from_slice(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x00");
        msg.extend_from_slice(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x14\x00\x0a\x00\x10");
        msg.extend_from_slice(&[1; 16]);

        // the scan fails
        let err = Output::scan_message(&msg).err().map(|e| e.to_string());
        assert_eq!(err.as_deref(), Some("more than one opt record present"));
    }

    // Exercises the flags of the header, which dig prints in the order qr aa
    // tc rd ra ad cd. Simulates a response that sets every flag, a response
    // that sets qr, rd and ra, and a query that sets rd and ad.
    #[test]
    fn header_prints_flags_in_dig_order() {
        for (bits, flags) in [
            (b"\x87\xb0", "qr aa tc rd ra ad cd"),
            (b"\x81\x80", "qr rd ra"),
            (b"\x01\x20", "rd ad"),
        ] {
            // a message about example. A with the flags field bits
            let mut msg = response(PLAIN, PLAIN);
            msg[2..4].copy_from_slice(bits);

            // the flags are named in the order of dig
            let header = MessageReader::new(&msg)
                .and_then(|mut mr| mr.header())
                .expect("failed to read the header");
            assert_eq!(Output::format_flags(&header), flags);
        }
    }

    // Exercises the flags of the OPT pseudosection, which dig prints as "do"
    // and "co" when the DO and the CO flags are set. Simulates a response
    // with an OPT record that sets either flag, both or none.
    #[test]
    fn opt_prints_do_and_co_flags() {
        let args = Args::try_parse_from(["ch4"]).expect("failed to parse the arguments");
        let cases = [
            (b"\x00\x00\x80\x00", " do"),
            (b"\x00\x00\x40\x00", " co"),
            (b"\x00\x00\xc0\x00", " do co"),
            (b"\x00\x00\x00\x00", ""),
        ];
        for (ttl, flags) in cases {
            // a response to example. A with an OPT record of UDP size 1232 and
            // the TTL field ttl, which holds the DO and the CO flags
            let mut msg = response(PLAIN, PLAIN);
            msg[11] = 1;
            msg.extend_from_slice(b"\x00\x00\x29\x04\xd0");
            msg.extend_from_slice(ttl);
            msg.extend_from_slice(b"\x00\x00");

            // the pseudosection names the flag only when it is set
            let output = Output::new(&args, &msg, None, None, None).expect("failed to scan");
            let opt = output
                .format_opt()
                .expect("failed to format the OPT record");
            assert_eq!(
                opt,
                format!(";; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:{flags}; udp: 1232\n")
            );
        }
    }

    // Exercises the EDNS options of the OPT pseudosection, which dig prints one
    // on a line after the EDNS line, in the order of the message, and an
    // option that ends past the data of the record, which is an error.
    // Simulates a response with the NSID of a server and an option without a
    // name, and a response whose option claims more data than it holds.
    #[test]
    fn opt_prints_options() {
        let args = Args::try_parse_from(["ch4"]).expect("failed to parse the arguments");
        for (rdata, expected) in [
            (
                &b"\x00\x0b\x00\x03\x00\x03ns1\xfd\xe9\x00\x00"[..],
                Some("; NSID: 6e 73 31 (\"ns1\")\n; OPT=65001:\n"),
            ),
            (b"\x00\x04\x00\x03\x00\x05ns1", None),
        ] {
            // a response to example. A with an OPT record of UDP size 1232
            // and the data rdata, which starts with its length
            let mut msg = response(PLAIN, PLAIN);
            msg[11] = 1;
            msg.extend_from_slice(b"\x00\x00\x29\x04\xd0\x00\x00\x00\x00");
            msg.extend_from_slice(rdata);

            // the options follow the EDNS line, or the message is an error
            let output = Output::new(&args, &msg, None, None, None).expect("failed to scan");
            let opt = output.format_opt().ok();
            let expected = expected.map(|options| {
                format!(";; OPT PSEUDOSECTION:\n; EDNS: version: 0, flags:; udp: 1232\n{options}")
            });
            assert_eq!(opt, expected);
        }
    }

    // Exercises a LOC record of a version other than 0, which rsdns refuses
    // and dig prints in its generic form. Simulates a response with a LOC
    // record of version 1.
    #[test]
    fn loc_of_another_version_prints_generic() {
        let args = Args::try_parse_from(["ch4"]).expect("failed to parse the arguments");
        // a response to example. A with a LOC record of version 1 in place of
        // the A record
        let mut msg = response(PLAIN, PLAIN);
        msg.truncate(msg.len() - 14);
        msg.extend_from_slice(b"\x00\x1d\x00\x01\x00\x00\x01\x2c\x00\x10");
        msg.extend_from_slice(b"\x01\x12\x16\x13\x8a\x8c\x5c\x40\x7b\x8b\x2a\x24\x00\x98\x96\x80");

        // the answer section prints the record in the generic form of dig
        let output = Output::new(&args, &msg, None, None, None).expect("failed to scan");
        let mut mr = MessageReader::new(&msg).expect("failed to read the message");
        let header = mr.header().expect("failed to read the header");
        output
            .format_question(&mut mr)
            .expect("failed to format the question");
        let records = output
            .format_records(&mut mr, &header)
            .expect("failed to format the records");
        assert!(
            records.ends_with("LOC    \\# 16 011216138A8C5C407B8B2A2400989680\n"),
            "{records}"
        );
    }

    // Exercises an ATMA record of a format other than 0 and 1, which rsdns
    // refuses and dig prints in its generic form, and one that holds the
    // format alone, which both refuse. Simulates responses with ATMA records
    // of format 2.
    #[test]
    fn atma_of_another_format_prints_generic() {
        let args = Args::try_parse_from(["ch4"]).expect("failed to parse the arguments");
        let cases: [(&[u8], Option<&str>); 2] = [
            (b"\x02\x01\x02", Some("ATMA   \\# 3 020102\n")),
            (b"\x02", None),
        ];
        for (data, printed) in cases {
            // a response to example. A with an ATMA record that holds data in
            // place of the A record
            let mut msg = response(PLAIN, PLAIN);
            msg.truncate(msg.len() - 14);
            msg.extend_from_slice(b"\x00\x22\x00\x01\x00\x00\x01\x2c\x00");
            msg.push(data.len() as u8);
            msg.extend_from_slice(data);

            // the answer section prints the record in the generic form of
            // dig, or fails on the record that holds the format alone
            let output = Output::new(&args, &msg, None, None, None).expect("failed to scan");
            let mut mr = MessageReader::new(&msg).expect("failed to read the message");
            let header = mr.header().expect("failed to read the header");
            output
                .format_question(&mut mr)
                .expect("failed to format the question");
            let records = output.format_records(&mut mr, &header);
            match printed {
                Some(printed) => {
                    let records = records.expect("failed to format the records");
                    assert!(records.ends_with(printed), "{records}");
                }
                None => assert!(records.is_err()),
            }
        }
    }

    // Exercises records of a type whose data dig reads in class IN alone,
    // which dig prints in the generic form in any other class, and A, which
    // ch4 prints in the classes IN and HS alone. Simulates A and AAAA records
    // of the classes IN, CH and HS, an A record of class CH that holds a
    // compressed name and a Chaosnet address in 4 bytes, which ch4 prints in
    // the generic form while dig prints the name and the address, and
    // NSAP-PTR records of the classes IN and CH, which rsdns reads in every
    // class.
    #[test]
    fn class_in_types_print_generic_in_other_classes() {
        let args = Args::try_parse_from(["ch4"]).expect("failed to parse the arguments");
        let a: &[u8] = b"\xc0\x00\x02\x01";
        let ch_a: &[u8] = b"\xc0\x0c\x04\xd2";
        let aaaa: &[u8] = b"\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
        let generic_aaaa = "\\# 16 20010DB8000000000000000000000001";
        let nsap_ptr: &[u8] = b"\x04host\x00";
        let cases = [
            (1, 1, a, "192.0.2.1"),
            (1, 4, a, "192.0.2.1"),
            (1, 3, ch_a, "\\# 4 C00C04D2"),
            (28, 1, aaaa, "2001:db8::1"),
            (28, 3, aaaa, generic_aaaa),
            (28, 4, aaaa, generic_aaaa),
            (23, 1, nsap_ptr, "host."),
            (23, 3, nsap_ptr, "\\# 6 04686F737400"),
        ];
        for (rtype, rclass, data, printed) in cases {
            // a response to example. A with a record of type rtype and class
            // rclass that holds data, in place of the A record
            let mut msg = response(PLAIN, PLAIN);
            msg.truncate(msg.len() - 14);
            msg.extend_from_slice(&u16::to_be_bytes(rtype));
            msg.extend_from_slice(&u16::to_be_bytes(rclass));
            msg.extend_from_slice(b"\x00\x00\x01\x2c\x00");
            msg.push(data.len() as u8);
            msg.extend_from_slice(data);

            // the record prints its data, or its data in the generic form
            let output = Output::new(&args, &msg, None, None, None).expect("failed to scan");
            let mut mr = MessageReader::new(&msg).expect("failed to read the message");
            let header = mr.header().expect("failed to read the header");
            output
                .format_question(&mut mr)
                .expect("failed to format the question");
            let records = output
                .format_records(&mut mr, &header)
                .expect("failed to format the records");
            assert!(records.ends_with(&format!(" {printed}\n")), "{records}");
        }
    }

    // Exercises the names of the classes, which ch4 prints as dig does:
    // RESERVED0 for class 0, which rsdns prints as CLASS0, and the names of
    // rsdns for the others. Simulates responses whose question and record are
    // of class 0, of the classes 2 and 254, which dig and rsdns print as
    // CLASS2 and NONE, and of class CH.
    #[test]
    fn classes_print_as_dig_names_them() {
        let args = Args::try_parse_from(["ch4"]).expect("failed to parse the arguments");
        let qclass = 12 + PLAIN.len() + 2;
        let rclass = qclass + 2 + PLAIN.len() + 2;
        for (class, name) in [(0, "RESERVED0"), (2, "CLASS2"), (254, "NONE"), (3, "CH")] {
            // a response to example. A whose question and record are of class
            // class
            let mut msg = response(PLAIN, PLAIN);
            msg[qclass..qclass + 2].copy_from_slice(&u16::to_be_bytes(class));
            msg[rclass..rclass + 2].copy_from_slice(&u16::to_be_bytes(class));

            // the question and the record name the class as dig does
            let output = Output::new(&args, &msg, None, None, None).expect("failed to scan");
            let mut mr = MessageReader::new(&msg).expect("failed to read the message");
            let header = mr.header().expect("failed to read the header");
            let question = output
                .format_question(&mut mr)
                .expect("failed to format the question");
            let records = output
                .format_records(&mut mr, &header)
                .expect("failed to format the records");
            // the class is the second column of the question, after the name,
            // and the third of the record, after the name and the TTL
            for (printed, column) in [(question, 1), (records, 2)] {
                let line = printed.lines().last().expect("no line printed");
                assert_eq!(line.split_whitespace().nth(column), Some(name), "{line}");
            }
        }
    }
}
