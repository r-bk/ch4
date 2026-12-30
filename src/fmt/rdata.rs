use crate::errors::{Result, kind};
use base64::{Engine as _, engine::general_purpose::STANDARD as Base64Engine};
use jiff::Timestamp;
use rsdns::{
    names::Name,
    records::{
        Class, Type,
        data::{self, SvcParam, SvcParamKey},
    },
};
use std::{
    fmt::{Display, Write},
    time::{SystemTime, UNIX_EPOCH},
};

const SPLIT_WIDTH: usize = 56;
const BASE32HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
const LOC_ZERO_ANGLE: u32 = 0x8000_0000;
const LOC_SEA_LEVEL: u32 = 10_000_000;
const DNSSEC_ALGORITHMS: &[(u8, &str)] = &[
    (1, "RSAMD5"),
    (2, "DH"),
    (3, "DSA"),
    (5, "RSASHA1"),
    (6, "NSEC3DSA"),
    (7, "NSEC3RSASHA1"),
    (8, "RSASHA256"),
    (10, "RSASHA512"),
    (12, "ECCGOST"),
    (13, "ECDSAP256SHA256"),
    (14, "ECDSAP384SHA384"),
    (15, "ED25519"),
    (16, "ED448"),
    (252, "INDIRECT"),
    (253, "PRIVATEDNS"),
    (254, "PRIVATEOID"),
];
const WKS_MAX_BITMAP: usize = 8192;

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

fn write_strings<W: Write>(w: &mut W, strings: &[Vec<u8>]) -> Result<()> {
    for (i, s) in strings.iter().enumerate() {
        if i > 0 {
            w.write_char(' ')?;
        }
        write_text(w, s)?;
    }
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
    for (i, chunk) in bytes.chunks(SPLIT_WIDTH / 2).enumerate() {
        if i > 0 {
            w.write_char(' ')?;
        }
        for b in chunk {
            write!(w, "{b:02X}")?;
        }
    }
    Ok(())
}

fn write_base64<W: Write>(w: &mut W, bytes: &[u8]) -> Result<()> {
    for (i, c) in Base64Engine.encode(bytes).chars().enumerate() {
        if i > 0 && i % SPLIT_WIDTH == 0 {
            w.write_char(' ')?;
        }
        w.write_char(c)?;
    }
    Ok(())
}

fn now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as u32)
}

fn write_time<W: Write>(w: &mut W, time: u32, now: u32) -> Result<()> {
    let secs = i64::from(now) + i64::from(time.wrapping_sub(now) as i32);
    let ts = Timestamp::new(secs, 0).map_err(|_| std::fmt::Error)?;
    write!(w, "{}", ts.strftime("%Y%m%d%H%M%S"))?;
    Ok(())
}

fn write_rrsig<W: Write>(w: &mut W, d: &data::Rrsig, now: u32) -> Result<()> {
    write!(
        w,
        "{} {} {} {} ",
        d.type_covered, d.algorithm, d.labels, d.original_ttl
    )?;
    write_time(w, d.signature_expiration, now)?;
    w.write_char(' ')?;
    write_time(w, d.signature_inception, now)?;
    write!(w, " {} {} ", d.key_tag, d.signer_name)?;
    write_base64(w, &d.signature)
}

fn write_sig<W: Write>(w: &mut W, d: &data::Sig, now: u32) -> Result<()> {
    write_mnemonic(w, d.type_covered.name(), d.type_covered.value())?;
    write!(w, " {} {} {} ", d.algorithm, d.labels, d.original_ttl)?;
    write_time(w, d.signature_expiration, now)?;
    w.write_char(' ')?;
    write_time(w, d.signature_inception, now)?;
    write!(w, " {} {} ", d.key_tag, d.signer_name)?;
    write_base64(w, &d.signature)
}

fn write_base32hex<W: Write>(w: &mut W, bytes: &[u8]) -> Result<()> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            w.write_char(BASE32HEX[((acc >> bits) & 0x1f) as usize] as char)?;
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        w.write_char(BASE32HEX[((acc << (5 - bits)) & 0x1f) as usize] as char)?;
    }
    Ok(())
}

fn write_salt<W: Write>(w: &mut W, salt: &[u8]) -> Result<()> {
    if salt.is_empty() {
        w.write_char('-')?;
    }
    for b in salt {
        write!(w, "{b:02X}")?;
    }
    Ok(())
}

fn write_types<W: Write>(w: &mut W, types: &[Type]) -> Result<()> {
    for t in types {
        write!(w, " {t}")?;
    }
    Ok(())
}

fn write_list<W: Write, T: Display>(w: &mut W, items: &[T]) -> Result<()> {
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            w.write_char(',')?;
        }
        write!(w, "{item}")?;
    }
    Ok(())
}

fn write_alpn_id<W: Write>(w: &mut W, id: &[u8]) -> Result<()> {
    for &b in id {
        match b {
            b',' => w.write_str("\\\\,")?,
            b'\\' => w.write_str("\\\\\\\\")?,
            b'"' => w.write_str("\\\"")?,
            0x21..=0x7e => w.write_char(b as char)?,
            _ => write!(w, "\\{b:03}")?,
        }
    }
    Ok(())
}

fn write_svc_param_key<W: Write>(w: &mut W, key: SvcParamKey) -> Result<()> {
    match key.name() {
        Some(name) if key <= SvcParamKey::DOHPATH => w.write_str(name)?,
        _ => write!(w, "key{}", key.value())?,
    }
    Ok(())
}

fn write_svc_param_text<W: Write>(w: &mut W, key: SvcParamKey, value: &[u8]) -> Result<()> {
    write_svc_param_key(w, key)?;
    if !value.is_empty() {
        w.write_char('=')?;
        write_text(w, value)?;
    }
    Ok(())
}

fn write_svcb<W: Write>(
    w: &mut W,
    priority: u16,
    target: &Name,
    params: &[SvcParam],
) -> Result<()> {
    write!(w, "{priority} {target}")?;
    for param in params {
        w.write_char(' ')?;
        match param {
            SvcParam::Mandatory(keys) => {
                w.write_str("mandatory=")?;
                for (i, key) in keys.iter().enumerate() {
                    if i > 0 {
                        w.write_char(',')?;
                    }
                    write_svc_param_key(w, *key)?;
                }
            }
            SvcParam::Alpn(ids) => {
                w.write_str("alpn=\"")?;
                for (i, id) in ids.iter().enumerate() {
                    if i > 0 {
                        w.write_char(',')?;
                    }
                    write_alpn_id(w, id)?;
                }
                w.write_char('"')?;
            }
            SvcParam::NoDefaultAlpn => w.write_str("no-default-alpn")?,
            SvcParam::Port(port) => write!(w, "port={port}")?,
            SvcParam::Ipv4Hint(addrs) => {
                w.write_str("ipv4hint=")?;
                write_list(w, addrs)?;
            }
            SvcParam::Ech(ech) => write!(w, "ech={}", Base64Engine.encode(ech))?,
            SvcParam::Ipv6Hint(addrs) => {
                w.write_str("ipv6hint=")?;
                write_list(w, addrs)?;
            }
            SvcParam::DohPath(path) => write_svc_param_text(w, param.key(), path)?,
            SvcParam::DocPath(segments) => {
                let mut value = Vec::new();
                for segment in segments {
                    value.push(segment.len() as u8);
                    value.extend_from_slice(segment);
                }
                write_svc_param_text(w, param.key(), &value)?;
            }
            SvcParam::Unknown { key, value } => write_svc_param_text(w, *key, value)?,
            SvcParam::Ohttp | SvcParam::Pvd => write_svc_param_key(w, param.key())?,
            _ => return kind::FORMAT.into(),
        }
    }
    Ok(())
}

pub fn is_printed_in(rtype: Type, rclass: Class) -> bool {
    match rtype {
        Type::A => rclass == Class::IN || rclass == Class::HS,
        Type::NSAP_PTR => rclass == Class::IN,
        _ => rtype.is_read_in(rclass),
    }
}

pub fn write_generic<W: Write>(w: &mut W, bytes: &[u8]) -> Result<()> {
    write!(w, "\\# {}", bytes.len())?;
    if !bytes.is_empty() {
        w.write_char(' ')?;
        write_hex(w, bytes)?;
    }
    Ok(())
}

fn write_loc_angle<W: Write>(w: &mut W, angle: u32, positive: char, negative: char) -> Result<()> {
    let (mut v, hemisphere) = match angle.checked_sub(LOC_ZERO_ANGLE) {
        Some(v) => (v, positive),
        None => (LOC_ZERO_ANGLE - angle, negative),
    };
    let thousandths = v % 1000;
    v /= 1000;
    let seconds = v % 60;
    v /= 60;
    let minutes = v % 60;
    v /= 60;
    write!(w, "{v} {minutes} {seconds}.{thousandths:03} {hemisphere}")?;
    Ok(())
}

fn write_loc_precision<W: Write>(w: &mut W, precision: u8) -> Result<()> {
    let base = u64::from(precision >> 4);
    let exponent = u32::from(precision & 0x0f);
    if exponent > 1 {
        write!(w, "{}m", base * 10u64.pow(exponent - 2))?;
    } else {
        write!(w, "0.{:02}m", base * 10u64.pow(exponent))?;
    }
    Ok(())
}

fn write_mnemonic<W: Write>(w: &mut W, mnemonic: Option<&str>, value: impl Display) -> Result<()> {
    match mnemonic {
        Some(mnemonic) => w.write_str(mnemonic)?,
        None => write!(w, "{value}")?,
    }
    Ok(())
}

fn apl_wire(d: &data::Apl) -> Result<Vec<u8>> {
    let mut wire = Vec::new();
    for item in &d.items {
        let (family, address) = match &item.address {
            data::AplAddress::Ipv4(address) => (1, address.octets().to_vec()),
            data::AplAddress::Ipv6(address) => (2, address.octets().to_vec()),
            data::AplAddress::Other { family, data } => (*family, data.clone()),
            _ => return kind::FORMAT.into(),
        };
        let len = address.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        wire.extend_from_slice(&family.to_be_bytes());
        wire.push(item.prefix);
        wire.push((u8::from(item.negation) << 7) | len as u8);
        wire.extend_from_slice(&address[..len]);
    }
    Ok(wire)
}

fn write_ilnp64<W: Write>(w: &mut W, preference: u16, v: u64) -> Result<()> {
    write!(
        w,
        "{preference} {:x}:{:x}:{:x}:{:x}",
        v >> 48,
        (v >> 32) & 0xffff,
        (v >> 16) & 0xffff,
        v & 0xffff
    )?;
    Ok(())
}

fn write_eui<W: Write>(w: &mut W, address: &[u8]) -> Result<()> {
    for (i, b) in address.iter().enumerate() {
        if i > 0 {
            w.write_char('-')?;
        }
        write!(w, "{b:02x}")?;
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

impl<W: Write> RDataFormatter<W, data::Mx> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Mx) -> Result<()> {
        write!(w, "{} {}", d.preference, d.exchange)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Txt> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Txt) -> Result<()> {
        write_strings(w, &d.strings)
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
        write_strings(w, &d.strings)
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

impl<W: Write> RDataFormatter<W, data::Dnskey> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Dnskey) -> Result<()> {
        write!(w, "{} {} {} ", d.flags, d.protocol, d.algorithm)?;
        write_base64(w, &d.public_key)
    }
}

impl<W: Write> RDataFormatter<W, data::Cdnskey> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Cdnskey) -> Result<()> {
        write!(w, "{} {} {} ", d.flags, d.protocol, d.algorithm)?;
        write_base64(w, &d.public_key)
    }
}

impl<W: Write> RDataFormatter<W, data::Rrsig> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Rrsig) -> Result<()> {
        write_rrsig(w, d, now())
    }
}

impl<W: Write> RDataFormatter<W, data::Nsec> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Nsec) -> Result<()> {
        write!(w, "{}", d.next_domain_name)?;
        write_types(w, &d.types)
    }
}

impl<W: Write> RDataFormatter<W, data::Nsec3> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Nsec3) -> Result<()> {
        write!(w, "{} {} {} ", d.hash_algorithm, d.flags, d.iterations)?;
        write_salt(w, &d.salt)?;
        w.write_char(' ')?;
        write_base32hex(w, &d.next_hashed_owner_name)?;
        write_types(w, &d.types)
    }
}

impl<W: Write> RDataFormatter<W, data::Nsec3param> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Nsec3param) -> Result<()> {
        write!(w, "{} {} {} ", d.hash_algorithm, d.flags, d.iterations)?;
        write_salt(w, &d.salt)
    }
}

impl<W: Write> RDataFormatter<W, data::Cds> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Cds) -> Result<()> {
        write!(w, "{} {} {} ", d.key_tag, d.algorithm, d.digest_type)?;
        write_hex(w, &d.digest)
    }
}

impl<W: Write> RDataFormatter<W, data::Sshfp> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Sshfp) -> Result<()> {
        write!(w, "{} {} ", d.algorithm, d.fingerprint_type)?;
        write_hex(w, &d.fingerprint)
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

impl<W: Write> RDataFormatter<W, data::Svcb> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Svcb) -> Result<()> {
        write_svcb(w, d.priority, &d.target, &d.params)
    }
}

impl<W: Write> RDataFormatter<W, data::Https> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Https) -> Result<()> {
        write_svcb(w, d.priority, &d.target, &d.params)
    }
}

impl<W: Write> RDataFormatter<W, data::Rp> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Rp) -> Result<()> {
        write!(w, "{} {}", d.mbox_dname, d.txt_dname)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Afsdb> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Afsdb) -> Result<()> {
        write!(w, "{} {}", d.subtype, d.hostname)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Kx> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Kx) -> Result<()> {
        write!(w, "{} {}", d.preference, d.exchanger)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Px> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Px) -> Result<()> {
        write!(w, "{} {} {}", d.preference, d.map822, d.mapx400)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Dname> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Dname) -> Result<()> {
        write!(w, "{}", d.target)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Loc> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Loc) -> Result<()> {
        write_loc_angle(w, d.latitude, 'N', 'S')?;
        w.write_char(' ')?;
        write_loc_angle(w, d.longitude, 'E', 'W')?;
        let (sign, altitude) = match d.altitude.checked_sub(LOC_SEA_LEVEL) {
            Some(above) => ("", above),
            None => ("-", LOC_SEA_LEVEL - d.altitude),
        };
        write!(w, " {sign}{}.{:02}m ", altitude / 100, altitude % 100)?;
        write_loc_precision(w, d.size)?;
        w.write_char(' ')?;
        write_loc_precision(w, d.horizontal_precision)?;
        w.write_char(' ')?;
        write_loc_precision(w, d.vertical_precision)
    }
}

impl<W: Write> RDataFormatter<W, data::Gpos> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Gpos) -> Result<()> {
        write_text(w, &d.latitude)?;
        w.write_char(' ')?;
        write_text(w, &d.longitude)?;
        w.write_char(' ')?;
        write_text(w, &d.altitude)
    }
}

impl<W: Write> RDataFormatter<W, data::Resinfo> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Resinfo) -> Result<()> {
        for (i, pair) in d.pairs.iter().enumerate() {
            if i > 0 {
                w.write_char(' ')?;
            }
            let mut text = pair.key.clone();
            if let Some(value) = &pair.value {
                text.push(b'=');
                text.extend_from_slice(value);
            }
            write_text(w, &text)?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Cert> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Cert) -> Result<()> {
        write_mnemonic(w, d.cert_type.name(), d.cert_type)?;
        write!(w, " {} ", d.key_tag)?;
        let algorithm = DNSSEC_ALGORITHMS
            .iter()
            .find(|(value, _)| *value == d.algorithm.value())
            .map(|(_, mnemonic)| *mnemonic);
        write_mnemonic(w, algorithm, d.algorithm)?;
        w.write_char(' ')?;
        write_base64(w, &d.certificate)
    }
}

impl<W: Write> RDataFormatter<W, data::Key> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Key) -> Result<()> {
        write!(w, "{} {} {}", d.flags, d.protocol, d.algorithm)?;
        if !d.public_key.is_empty() {
            w.write_char(' ')?;
            write_base64(w, &d.public_key)?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Ipseckey> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Ipseckey) -> Result<()> {
        write!(
            w,
            "{} {} {} ",
            d.precedence,
            d.gateway.gateway_type(),
            d.algorithm
        )?;
        match &d.gateway {
            data::IpseckeyGateway::None => w.write_char('.')?,
            data::IpseckeyGateway::Ipv4(address) => write!(w, "{address}")?,
            data::IpseckeyGateway::Ipv6(address) => write!(w, "{address}")?,
            data::IpseckeyGateway::Name(name) => write!(w, "{name}")?,
            _ => return kind::FORMAT.into(),
        }
        if !d.public_key.is_empty() {
            w.write_char(' ')?;
            write_base64(w, &d.public_key)?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Dhcid> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Dhcid) -> Result<()> {
        write_base64(w, &d.data)
    }
}

impl<W: Write> RDataFormatter<W, data::Openpgpkey> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Openpgpkey) -> Result<()> {
        write_base64(w, &d.public_key)
    }
}

impl<W: Write> RDataFormatter<W, data::Smimea> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Smimea) -> Result<()> {
        write!(
            w,
            "{} {} {} ",
            d.certificate_usage, d.selector, d.matching_type
        )?;
        write_hex(w, &d.association_data)
    }
}

impl<W: Write> RDataFormatter<W, data::Hip> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Hip) -> Result<()> {
        write!(w, "{} ", d.algorithm)?;
        for b in &d.hit {
            write!(w, "{b:02X}")?;
        }
        write!(w, " {}", Base64Engine.encode(&d.public_key))?;
        for server in &d.rendezvous_servers {
            write!(w, " {server}")?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Uri> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Uri) -> Result<()> {
        write!(w, "{} {} ", d.priority, d.weight)?;
        write_text(w, &d.target)
    }
}

impl<W: Write> RDataFormatter<W, data::Nsap> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Nsap) -> Result<()> {
        w.write_str("0x")?;
        for b in &d.address {
            write!(w, "{b:02x}")?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Apl> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Apl) -> Result<()> {
        let known = |item: &data::AplItem| {
            matches!(
                item.address,
                data::AplAddress::Ipv4(_) | data::AplAddress::Ipv6(_)
            )
        };
        if !d.items.iter().all(known) {
            return write_generic(w, &apl_wire(d)?);
        }
        for (i, item) in d.items.iter().enumerate() {
            if i > 0 {
                w.write_char(' ')?;
            }
            if item.negation {
                w.write_char('!')?;
            }
            match &item.address {
                data::AplAddress::Ipv4(address) => write!(w, "1:{address}")?,
                data::AplAddress::Ipv6(address) => write!(w, "2:{address}")?,
                _ => return kind::FORMAT.into(),
            }
            write!(w, "/{}", item.prefix)?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Csync> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Csync) -> Result<()> {
        write!(w, "{} {}", d.soa_serial, d.flags)?;
        write_types(w, &d.types)
    }
}

impl<W: Write> RDataFormatter<W, data::Zonemd> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Zonemd) -> Result<()> {
        write!(w, "{} {} {} ", d.serial, d.scheme, d.hash_algorithm)?;
        write_hex(w, &d.digest)
    }
}

impl<W: Write> RDataFormatter<W, data::Dsync> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Dsync) -> Result<()> {
        write!(w, "{} ", d.rrtype)?;
        write_mnemonic(w, d.scheme.name(), d.scheme)?;
        write!(w, " {} {}", d.port, d.target)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Nid> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Nid) -> Result<()> {
        write_ilnp64(w, d.preference, d.node_id)
    }
}

impl<W: Write> RDataFormatter<W, data::L32> for RDataFmt {
    fn fmt(w: &mut W, d: &data::L32) -> Result<()> {
        write!(w, "{} {}", d.preference, d.locator32)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::L64> for RDataFmt {
    fn fmt(w: &mut W, d: &data::L64) -> Result<()> {
        write_ilnp64(w, d.preference, d.locator64)
    }
}

impl<W: Write> RDataFormatter<W, data::Lp> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Lp) -> Result<()> {
        write!(w, "{} {}", d.preference, d.fqdn)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Eui48> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Eui48) -> Result<()> {
        write_eui(w, &d.address)
    }
}

impl<W: Write> RDataFormatter<W, data::Eui64> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Eui64) -> Result<()> {
        write_eui(w, &d.address)
    }
}

impl<W: Write> RDataFormatter<W, data::Md> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Md) -> Result<()> {
        write!(w, "{}", d.madname)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Mf> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Mf) -> Result<()> {
        write!(w, "{}", d.madname)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Mb> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Mb) -> Result<()> {
        write!(w, "{}", d.madname)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Mg> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Mg) -> Result<()> {
        write!(w, "{}", d.mgmname)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Mr> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Mr) -> Result<()> {
        write!(w, "{}", d.newname)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Minfo> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Minfo) -> Result<()> {
        write!(w, "{} {}", d.rmailbx, d.emailbx)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Null> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Null) -> Result<()> {
        write_generic(w, &d.anything)
    }
}

impl<W: Write> RDataFormatter<W, data::Wks> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Wks) -> Result<()> {
        if d.bitmap.len() > WKS_MAX_BITMAP || d.bitmap.last() == Some(&0) {
            return Err(rsdns::Error::from(rsdns::errors::kind::BAD_RECORD_DATA).into());
        }
        write!(w, "{} {}", d.address, d.protocol)?;
        for (i, &b) in d.bitmap.iter().enumerate() {
            for j in 0..8 {
                if b & (0x80 >> j) != 0 {
                    write!(w, " {}", i * 8 + j)?;
                }
            }
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::X25> for RDataFmt {
    fn fmt(w: &mut W, d: &data::X25) -> Result<()> {
        write_text(w, &d.psdn_address)
    }
}

impl<W: Write> RDataFormatter<W, data::Isdn> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Isdn) -> Result<()> {
        write_text(w, &d.isdn_address)?;
        if let Some(sa) = &d.sa {
            w.write_char(' ')?;
            write_text(w, sa)?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Ninfo> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Ninfo) -> Result<()> {
        write_strings(w, &d.strings)
    }
}

impl<W: Write> RDataFormatter<W, data::Avc> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Avc) -> Result<()> {
        write_strings(w, &d.strings)
    }
}

impl<W: Write> RDataFormatter<W, data::Wallet> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Wallet) -> Result<()> {
        write_strings(w, &d.strings)
    }
}

impl<W: Write> RDataFormatter<W, data::Rt> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Rt) -> Result<()> {
        write!(w, "{} {}", d.preference, d.intermediate_host)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::NsapPtr> for RDataFmt {
    fn fmt(w: &mut W, d: &data::NsapPtr) -> Result<()> {
        write!(w, "{}", d.owner)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Talink> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Talink) -> Result<()> {
        write!(w, "{} {}", d.previous_name, d.next_name)?;
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Sig> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Sig) -> Result<()> {
        write_sig(w, d, now())
    }
}

impl<W: Write> RDataFormatter<W, data::Nxt> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Nxt) -> Result<()> {
        write!(w, "{}", d.next_domain_name)?;
        for &t in &d.types {
            w.write_char(' ')?;
            write_mnemonic(w, t.name(), t.value())?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Dlv> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Dlv) -> Result<()> {
        write!(w, "{} {} {} ", d.key_tag, d.algorithm, d.digest_type)?;
        write_hex(w, &d.digest)
    }
}

impl<W: Write> RDataFormatter<W, data::Ta> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Ta) -> Result<()> {
        write!(w, "{} {} {} ", d.key_tag, d.algorithm, d.digest_type)?;
        write_hex(w, &d.digest)
    }
}

impl<W: Write> RDataFormatter<W, data::Rkey> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Rkey) -> Result<()> {
        write!(w, "{} {} {} ", d.flags, d.protocol, d.algorithm)?;
        write_base64(w, &d.public_key)
    }
}

impl<W: Write> RDataFormatter<W, data::A6> for RDataFmt {
    fn fmt(w: &mut W, d: &data::A6) -> Result<()> {
        write!(w, "{} ", d.prefix_len)?;
        if d.prefix_len != 128 {
            write!(w, "{}", d.address_suffix)?;
        }
        if let Some(prefix_name) = &d.prefix_name {
            write!(w, " {prefix_name}")?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Amtrelay> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Amtrelay) -> Result<()> {
        let discovery_optional = u8::from(d.discovery_optional);
        if let data::AmtrelayRelay::Unknown(relay_type, relay) = &d.relay {
            let octet = (discovery_optional << 7) | relay_type;
            return write_generic(w, &[&[d.precedence, octet], relay.as_slice()].concat());
        }
        write!(
            w,
            "{} {discovery_optional} {} ",
            d.precedence,
            d.relay.relay_type()
        )?;
        match &d.relay {
            data::AmtrelayRelay::None => w.write_char('.')?,
            data::AmtrelayRelay::Ipv4(address) => write!(w, "{address}")?,
            data::AmtrelayRelay::Ipv6(address) => write!(w, "{address}")?,
            data::AmtrelayRelay::Name(name) => write!(w, "{name}")?,
            _ => return kind::FORMAT.into(),
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Eid> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Eid) -> Result<()> {
        if d.endpoint_identifier.is_empty() {
            return Err(rsdns::Error::from(rsdns::errors::kind::BAD_RECORD_DATA).into());
        }
        write_hex(w, &d.endpoint_identifier)
    }
}

impl<W: Write> RDataFormatter<W, data::Nimloc> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Nimloc) -> Result<()> {
        if d.locator.is_empty() {
            return Err(rsdns::Error::from(rsdns::errors::kind::BAD_RECORD_DATA).into());
        }
        write_hex(w, &d.locator)
    }
}

impl<W: Write> RDataFormatter<W, data::Atma> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Atma) -> Result<()> {
        match &d.address {
            data::AtmaAddress::Aesa(address) => {
                for b in address {
                    write!(w, "{b:02x}")?;
                }
            }
            data::AtmaAddress::E164(address) => {
                w.write_char('+')?;
                write_tag(w, address)?;
            }
            _ => return kind::FORMAT.into(),
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Hhit> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Hhit) -> Result<()> {
        write_base64(w, &d.data)
    }
}

impl<W: Write> RDataFormatter<W, data::Brid> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Brid) -> Result<()> {
        write_base64(w, &d.data)
    }
}

impl<W: Write> RDataFormatter<W, data::Sink> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Sink) -> Result<()> {
        let Some((octet, data)) = d.data.split_first() else {
            return Err(rsdns::Error::from(rsdns::errors::kind::BAD_RECORD_DATA).into());
        };
        write!(w, "{} {} {octet}", d.coding, d.subcoding)?;
        if !data.is_empty() {
            w.write_char(' ')?;
            write_base64(w, data)?;
        }
        Ok(())
    }
}

impl<W: Write> RDataFormatter<W, data::Doa> for RDataFmt {
    fn fmt(w: &mut W, d: &data::Doa) -> Result<()> {
        write!(w, "{} {} {} ", d.enterprise, d.doa_type, d.location)?;
        write_text(w, &d.media_type)?;
        if d.data.is_empty() {
            w.write_str(" -")?;
        } else {
            write!(w, " {}", Base64Engine.encode(&d.data))?;
        }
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

    // Parses the name of record data.
    fn name(s: &str) -> Name {
        s.parse().expect("failed to parse the name")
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
                strings: vec![text.to_vec()],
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
            strings: vec![b"v=spf1 \"x\" -all\x1b".to_vec()],
        };
        assert_eq!(fmt(&spf), r#""v=spf1 \"x\" -all\027""#);
    }

    // Exercises TXT and SPF records of several character-strings, which dig
    // prints apart, each in quotes and escaped on its own. Simulates an SPF
    // policy split into two strings and strings that a server controls.
    #[test]
    fn txt_and_spf_print_strings_apart() {
        let cases: [(&[&[u8]], &str); 3] = [
            // a policy split into two strings
            (
                &[b"v=spf1 ip4:192.0.2.0/24 ", b"-all"],
                r#""v=spf1 ip4:192.0.2.0/24 " "-all""#,
            ),
            // an empty string between two others
            (&[b"a", b"", b"b"], r#""a" "" "b""#),
            // a double quote and ESC, escaped in each string
            (&[b"\"", b"\x1b"], r#""\"" "\027""#),
        ];
        for (strings, printed) in cases {
            // format a TXT and an SPF record of the strings and compare with
            // dig
            let strings: Vec<Vec<u8>> = strings.iter().map(|s| s.to_vec()).collect();
            let txt = data::Txt {
                strings: strings.clone(),
            };
            assert_eq!(fmt(&txt), printed);
            let spf = data::Spf { strings };
            assert_eq!(fmt(&spf), printed);
        }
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
                flags: flags.into(),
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
    // as a DS digest is.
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

    // Exercises SVCB and HTTPS, printed as dig does: the priority, the target
    // name and every parameter as key=value. Keys up to dohpath print by name
    // and later ones as keyN, as BIND names them. Simulates ALPN ids and
    // values that a server controls.
    #[test]
    fn svcb_and_https_print_like_dig() {
        let ipv4 = |a, b, c, d| std::net::Ipv4Addr::new(a, b, c, d);
        let cases = [
            // the alias form, without parameters
            (0, "alias.example.com.", vec![], "0 alias.example.com."),
            // the service form of a typical HTTPS record
            (
                1,
                ".",
                vec![
                    SvcParam::Alpn(vec![b"h3".to_vec(), b"h2".to_vec()]),
                    SvcParam::Ipv4Hint(vec![ipv4(192, 0, 2, 1), ipv4(192, 0, 2, 2)]),
                    SvcParam::Ipv6Hint(vec!["2001:db8::1".parse().unwrap()]),
                ],
                r#"1 . alpn="h3,h2" ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1"#,
            ),
            // ALPN ids with a comma, a backslash, a double quote, a space, a
            // semicolon and bytes outside printable ASCII
            (
                1,
                "svc.example.com.",
                vec![SvcParam::Alpn(vec![
                    b"a,b".to_vec(),
                    b"c\\d".to_vec(),
                    b"e\"f".to_vec(),
                    b"g h".to_vec(),
                    b"\x01".to_vec(),
                    b"\xff".to_vec(),
                    b"x;y".to_vec(),
                ])],
                r#"1 svc.example.com. alpn="a\\,b,c\\\\d,e\"f,g\032h,\001,\255,x;y""#,
            ),
            // every parameter that rsdns reads, and unknown keys with and
            // without a value
            (
                16,
                "svc.example.com.",
                vec![
                    SvcParam::Mandatory(vec![SvcParamKey::ALPN, SvcParamKey::PORT]),
                    SvcParam::Alpn(vec![b"h2".to_vec()]),
                    SvcParam::NoDefaultAlpn,
                    SvcParam::Port(8443),
                    SvcParam::Ipv4Hint(vec![ipv4(192, 0, 2, 1)]),
                    SvcParam::Ech(vec![0x00, 0x02, 0xab, 0xcd]),
                    SvcParam::Ipv6Hint(vec!["2001:db8::1".parse().unwrap()]),
                    SvcParam::DohPath(b"/dns-query{?dns}".to_vec()),
                    SvcParam::Ohttp,
                    SvcParam::DocPath(vec![b"dns".to_vec(), b"q".to_vec()]),
                    SvcParam::Pvd,
                    SvcParam::Unknown {
                        key: SvcParamKey::from(65000),
                        value: b"x\"y\\z\x01 ;,".to_vec(),
                    },
                    SvcParam::Unknown {
                        key: SvcParamKey::from(65001),
                        value: vec![],
                    },
                ],
                "16 svc.example.com. mandatory=alpn,port alpn=\"h2\" no-default-alpn \
                 port=8443 ipv4hint=192.0.2.1 ech=AAKrzQ== ipv6hint=2001:db8::1 \
                 dohpath=\"/dns-query{?dns}\" key8 key10=\"\\003dns\\001q\" key11 \
                 key65000=\"x\\\"y\\\\z\\001 ;,\" key65001",
            ),
            // mandatory keys past dohpath, and a dohpath with escapes
            (
                1,
                ".",
                vec![
                    SvcParam::Mandatory(vec![
                        SvcParamKey::DOHPATH,
                        SvcParamKey::OHTTP,
                        SvcParamKey::from(65000),
                    ]),
                    SvcParam::DohPath(b"/q{?dns}\"\\ \x01".to_vec()),
                    SvcParam::Ohttp,
                    SvcParam::Unknown {
                        key: SvcParamKey::from(65000),
                        value: b"v".to_vec(),
                    },
                ],
                r#"1 . mandatory=dohpath,key8,key65000 dohpath="/q{?dns}\"\\ \001" key8 key65000="v""#,
            ),
            // the root path of DNS over CoAP has no value
            (1, ".", vec![SvcParam::DocPath(vec![])], "1 . key10"),
        ];
        for (priority, target, params, printed) in cases {
            // format an SVCB and an HTTPS record of the case and compare
            // both with dig
            let target: Name = target.parse().expect("failed to parse the name");
            let svcb = data::Svcb {
                priority,
                target: target.clone(),
                params: params.clone(),
            };
            assert_eq!(fmt(&svcb), printed);
            let https = data::Https {
                priority,
                target,
                params,
            };
            assert_eq!(fmt(&https), printed);
        }
    }

    // Exercises DNSKEY and CDNSKEY, printed as dig does: the flags, the
    // protocol and the algorithm as numbers, and the public key in base64
    // with a space after every 56 characters, as dig splits it by default.
    // Simulates keys around the split width, the SEP key of cloudflare.com
    // and the delete form of RFC 8078.
    #[test]
    fn dnskey_prints_like_dig() {
        let key = |n: usize| (0..n).map(|i| i as u8).collect::<Vec<u8>>();
        let cases = [
            // a key shorter than one split
            (256, 3, 13, key(3), "256 3 13 AAEC"),
            // a key of exactly 56 characters takes no space
            (
                257,
                3,
                13,
                key(42),
                "257 3 13 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygp",
            ),
            // one byte more starts a second group, with the padding
            (
                257,
                3,
                13,
                key(43),
                "257 3 13 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygp Kg==",
            ),
            // the SEP key of cloudflare.com, of algorithm 13
            (
                257,
                3,
                13,
                Base64Engine
                    .decode(
                        "mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+\
                         KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
                    )
                    .expect("failed to decode the key"),
                "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+ \
                 KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
            ),
            // the delete form of RFC 8078, flags with the Revoke bit, and a
            // protocol and an algorithm with no meaning
            (0, 3, 0, vec![0], "0 3 0 AA=="),
            (385, 0, 200, key(1), "385 0 200 AA=="),
        ];
        for (flags, protocol, algorithm, public_key, printed) in cases {
            // format a DNSKEY record of the case and compare with dig
            let dnskey = data::Dnskey {
                flags: flags.into(),
                protocol,
                algorithm: algorithm.into(),
                public_key: public_key.clone(),
            };
            assert_eq!(fmt(&dnskey), printed);

            // a CDNSKEY record of the same fields prints the same
            let cdnskey = data::Cdnskey {
                flags: flags.into(),
                protocol,
                algorithm: algorithm.into(),
                public_key,
            };
            assert_eq!(fmt(&cdnskey), printed);
        }
    }

    // Exercises the times of RRSIG, printed as dig does: as YYYYMMDDHHMMSS in
    // UTC, of the time nearest to now with the 32-bit value, by the serial
    // arithmetic of RFC 4034 section 3.1.5. Simulates a clock at fixed times.
    #[test]
    fn rrsig_time_follows_dig() {
        let now: u32 = 1_798_399_484;
        let cases = [
            // a time a day after now, of a clock at 20261227192444
            (now + 86_400, now, "20261228192444"),
            // a time two days before now
            (now - 2 * 86_400, now, "20261225192444"),
            // now itself
            (now, now, "20261227192444"),
            // the epoch, 57 years before now
            (0, now, "19700101000000"),
            // a time up to 2^31 - 1 seconds after now stays in the future
            (now.wrapping_add(0x7fff_ffff), now, "20950114223851"),
            // one second more wraps back into the past, before the epoch
            (now.wrapping_add(0x8000_0000), now, "19581209161036"),
            // a clock past 2038 maps a small value past 2106
            (1, 0xf000_0000, "21060207062817"),
            // a clock at the epoch maps 2^31 - 1 to 2038 and 2^31 to 1901
            (0x7fff_ffff, 0, "20380119031407"),
            (0x8000_0000, 0, "19011213204552"),
        ];
        for (time, now, printed) in cases {
            // format the time with the clock of the case and compare with dig
            let mut s = String::new();
            write_time(&mut s, time, now).expect("failed to format the time");
            assert_eq!(s, printed, "{time} at {now}");
        }
    }

    // Exercises RRSIG, printed as dig does: the type covered by name, the
    // algorithm, the labels, the original TTL, the expiration and the
    // inception times, the key tag, the signer's name and the signature in
    // base64 with a space after every 56 characters. Simulates the answer of
    // cloudflare.com A and a record of a type with no name.
    #[test]
    fn rrsig_prints_like_dig() {
        let now = 1_798_399_484;
        let signature = Base64Engine
            .decode(
                "FoIEoM6rZRIeCt5m56WMaKcHdDNn1ierAZzQPpaew8d2S4o6GYC6z1vz\
                 pZIIKyjbDbKOTfWJ6mLaBLMmXuPHmQ==",
            )
            .expect("failed to decode the signature");
        let cases = [
            // the signature of the A records of cloudflare.com
            (
                Type::A,
                13,
                2,
                300,
                1_798_493_084,
                1_798_313_084,
                34505,
                "cloudflare.com.",
                signature,
                "A 13 2 300 20261228212444 20261226192444 34505 cloudflare.com. \
                 FoIEoM6rZRIeCt5m56WMaKcHdDNn1ierAZzQPpaew8d2S4o6GYC6z1vz \
                 pZIIKyjbDbKOTfWJ6mLaBLMmXuPHmQ==",
            ),
            // a type and an algorithm with no name, signed by the root
            (
                Type::from(65280),
                200,
                0,
                0,
                0,
                0,
                0,
                ".",
                vec![0xff],
                "TYPE65280 200 0 0 19700101000000 19700101000000 0 . /w==",
            ),
        ];
        for (
            type_covered,
            algorithm,
            labels,
            original_ttl,
            signature_expiration,
            signature_inception,
            key_tag,
            signer,
            signature,
            printed,
        ) in cases
        {
            // format a record of the case with a fixed clock and compare
            // with dig
            let rrsig = data::Rrsig {
                type_covered,
                algorithm: algorithm.into(),
                labels,
                original_ttl,
                signature_expiration,
                signature_inception,
                key_tag,
                signer_name: signer.parse().expect("failed to parse the signer"),
                signature,
            };
            let mut s = String::new();
            write_rrsig(&mut s, &rrsig, now).expect("failed to format the record");
            assert_eq!(s, printed);
        }
    }

    // Exercises NSEC, printed as dig does: the next domain name and the types
    // of the bitmap by name, each after a space. Simulates a record of a
    // chain, the compact denial of RFC 9824 and a type with no name.
    #[test]
    fn nsec_prints_like_dig() {
        let cases: [(&str, &[Type], &str); 3] = [
            // a record of the NSEC chain of isc.org
            (
                "ns-ext.isc.org.",
                &[Type::A, Type::RRSIG, Type::NSEC],
                "ns-ext.isc.org. A RRSIG NSEC",
            ),
            // the compact denial of a name that does not exist, with the
            // NXNAME type, which dig 9.20 prints as TYPE128
            (
                "\\000.a.example.",
                &[Type::RRSIG, Type::NSEC, Type::NXNAME],
                "\\000.a.example. RRSIG NSEC NXNAME",
            ),
            // the last record of a chain points back to the apex
            (
                "example.",
                &[Type::NS, Type::SOA, Type::DNSKEY, Type::from(65535)],
                "example. NS SOA DNSKEY TYPE65535",
            ),
        ];
        for (next, types, printed) in cases {
            // format a record of the case and compare with dig
            let nsec = data::Nsec {
                next_domain_name: next.parse().expect("failed to parse the name"),
                types: types.to_vec(),
            };
            assert_eq!(fmt(&nsec), printed);
        }
    }

    // Exercises the base32hex of the next hashed owner name of NSEC3, which
    // dig prints with the digits and the capital letters of RFC 4648
    // section 7 and no padding. Simulates the test vectors of RFC 4648
    // section 10.
    #[test]
    fn base32hex_follows_rfc4648() {
        let cases: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "CO"),
            (b"fo", "CPNG"),
            (b"foo", "CPNMU"),
            (b"foob", "CPNMUOG"),
            (b"fooba", "CPNMUOJ1"),
            (b"foobar", "CPNMUOJ1E8"),
        ];
        for (bytes, printed) in cases {
            // encode the bytes of the case and compare with the RFC
            let mut s = String::new();
            write_base32hex(&mut s, bytes).expect("failed to encode the bytes");
            assert_eq!(s, printed);
        }
    }

    // Exercises NSEC3 and NSEC3PARAM, printed as dig does: the hash
    // algorithm, the flags and the iterations as numbers, the salt in
    // uppercase hex or - when it is empty, and for NSEC3 the next hashed
    // owner name in base32hex and the types of the bitmap by name. Simulates
    // the NSEC3 records of com and a salted zone.
    #[test]
    fn nsec3_prints_like_dig() {
        let hash: &[u8] = &[
            0x65, 0x01, 0xa1, 0x96, 0x3b, 0xe1, 0x22, 0x73, 0x40, 0xcc, 0x8d, 0xd6, 0x92, 0x04,
            0x8c, 0x9d, 0xcd, 0xc2, 0xfb, 0x35,
        ];
        // the hash algorithm, the flags, the iterations, the salt, the types
        // and the data of the NSEC3 and the NSEC3PARAM records as dig prints it
        type Case<'a> = (u8, u8, u16, &'a [u8], &'a [Type], &'a str, &'a str);
        let cases: [Case; 4] = [
            // the record of the apex of com, with the Opt-Out flag
            (
                1,
                1,
                0,
                &[],
                &[
                    Type::NS,
                    Type::SOA,
                    Type::RRSIG,
                    Type::DNSKEY,
                    Type::NSEC3PARAM,
                ],
                "1 1 0 - CK0Q35HRS4H76G6CHNB9414CJN6S5UPL NS SOA RRSIG DNSKEY NSEC3PARAM",
                "1 1 0 -",
            ),
            // a salted zone with iterations
            (
                1,
                0,
                10,
                &[0xaa, 0xbb, 0xcc, 0x0d],
                &[Type::A, Type::RRSIG],
                "1 0 10 AABBCC0D CK0Q35HRS4H76G6CHNB9414CJN6S5UPL A RRSIG",
                "1 0 10 AABBCC0D",
            ),
            // a bitmap with no types, of an empty non-terminal
            (
                1,
                0,
                0,
                &[],
                &[],
                "1 0 0 - CK0Q35HRS4H76G6CHNB9414CJN6S5UPL",
                "1 0 0 -",
            ),
            // a hash algorithm and flags with no meaning, the largest
            // iterations and a type with no name
            (
                200,
                0xff,
                65535,
                &[0x00],
                &[Type::from(65535)],
                "200 255 65535 00 CK0Q35HRS4H76G6CHNB9414CJN6S5UPL TYPE65535",
                "200 255 65535 00",
            ),
        ];
        for (hash_algorithm, flags, iterations, salt, types, nsec3_printed, param_printed) in cases
        {
            // format an NSEC3 record of the case and compare with dig
            let nsec3 = data::Nsec3 {
                hash_algorithm: hash_algorithm.into(),
                flags: flags.into(),
                iterations,
                salt: salt.to_vec(),
                next_hashed_owner_name: hash.to_vec(),
                types: types.to_vec(),
            };
            assert_eq!(fmt(&nsec3), nsec3_printed);

            // format an NSEC3PARAM record of the same parameters
            let nsec3param = data::Nsec3param {
                hash_algorithm: hash_algorithm.into(),
                flags: flags.into(),
                iterations,
                salt: salt.to_vec(),
            };
            assert_eq!(fmt(&nsec3param), param_printed);
        }
    }

    // Exercises CDS, printed as dig does, as the DS record of the same
    // fields. Simulates the CDS record of cloudflare.com and the delete form
    // of RFC 8078.
    #[test]
    fn cds_prints_like_dig() {
        let digest: &[u8] = &[
            0x32, 0x99, 0x68, 0x39, 0xa6, 0xd8, 0x08, 0xaf, 0xe3, 0xeb, 0x4a, 0x79, 0x5a, 0x0e,
            0x6a, 0x7a, 0x39, 0xa7, 0x6f, 0xc5, 0x2f, 0xf2, 0x28, 0xb2, 0x2b, 0x76, 0xf6, 0xd6,
            0x38, 0x26, 0xf2, 0xb9,
        ];
        let cases: [(u16, u8, u8, &[u8], &str); 2] = [
            // the CDS record of cloudflare.com
            (
                2371,
                13,
                2,
                digest,
                "2371 13 2 32996839A6D808AFE3EB4A795A0E6A7A39A76FC52FF228B22B76F6D6 3826F2B9",
            ),
            // the delete form, which asks the parent to remove the DS records
            (0, 0, 0, &[0], "0 0 0 00"),
        ];
        for (key_tag, algorithm, digest_type, digest, printed) in cases {
            // format a CDS record of the case and compare with dig
            let cds = data::Cds {
                key_tag,
                algorithm: algorithm.into(),
                digest_type: digest_type.into(),
                digest: digest.to_vec(),
            };
            assert_eq!(fmt(&cds), printed);

            // a DS record of the same fields prints the same
            let ds = data::Ds {
                key_tag,
                algorithm: algorithm.into(),
                digest_type: digest_type.into(),
                digest: digest.to_vec(),
            };
            assert_eq!(fmt(&ds), printed);
        }
    }

    // Exercises RP, printed as dig does: the mailbox and the name of its TXT
    // records. Simulates a record with both names, and one with the root
    // name for both, which stands for neither.
    #[test]
    fn rp_prints_like_dig() {
        let cases = [
            // a mailbox and the name of its TXT records
            (
                "mbox.example.",
                "txt.example.",
                "mbox.example. txt.example.",
            ),
            // neither a mailbox nor TXT records
            (".", ".", ". ."),
        ];
        for (mbox, txt, printed) in cases {
            // format a record of the case and compare with dig
            let rp = data::Rp {
                mbox_dname: name(mbox),
                txt_dname: name(txt),
            };
            assert_eq!(fmt(&rp), printed);
        }
    }

    // Exercises AFSDB, printed as dig does: the subtype and the host name.
    // Simulates an AFS database server and the largest subtype with the root
    // name.
    #[test]
    fn afsdb_prints_like_dig() {
        let cases = [
            // an AFS version 3 volume location server
            (1, "afs.example.", "1 afs.example."),
            // the largest subtype and the root name
            (65535, ".", "65535 ."),
        ];
        for (subtype, hostname, printed) in cases {
            // format a record of the case and compare with dig
            let afsdb = data::Afsdb {
                subtype,
                hostname: name(hostname),
            };
            assert_eq!(fmt(&afsdb), printed);
        }
    }

    // Exercises KX, printed as dig does: the preference and the key
    // exchanger. Simulates a key exchanger of the largest preference.
    #[test]
    fn kx_prints_like_dig() {
        // format a record and compare with dig
        let kx = data::Kx {
            preference: 65535,
            exchanger: name("kx.example."),
        };
        assert_eq!(fmt(&kx), "65535 kx.example.");
    }

    // Exercises PX, printed as dig does: the preference, the RFC 822 domain
    // and the X.400 domain. Simulates a mapping between two domains.
    #[test]
    fn px_prints_like_dig() {
        // format a record and compare with dig
        let px = data::Px {
            preference: 10,
            map822: name("map822.example."),
            mapx400: name("mapx400.example."),
        };
        assert_eq!(fmt(&px), "10 map822.example. mapx400.example.");
    }

    // Exercises DNAME, printed as dig does: the target name. Simulates the
    // redirection of a subtree.
    #[test]
    fn dname_prints_like_dig() {
        // format a record and compare with dig
        let dname = data::Dname {
            target: name("target.example."),
        };
        assert_eq!(fmt(&dname), "target.example.");
    }

    // Exercises LOC, printed as dig does: the latitude and the longitude in
    // degrees, minutes and seconds, the altitude in meters, and the size and
    // the precisions in meters. Simulates places in every hemisphere, below
    // and above the sea, and the bounds of every field.
    #[test]
    fn loc_prints_like_dig() {
        let cases = [
            // north and west, below the sea, the precisions of whole meters
            (
                (2299987176, 1891577364, 9997500),
                (0x12, 0x35, 0x13),
                "42 21 43.528 N 71 5 6.284 W -25.00m 1m 3000m 10m",
            ),
            // south and east, below the sea, the precisions below one meter
            (
                (2025598136, 2691857648, 9998950),
                (0x11, 0x10, 0x00),
                "33 51 25.512 S 151 12 54.000 E -10.50m 0.10m 0.01m 0.00m",
            ),
            // less than a meter below the sea
            (
                (0x8000_0000, 0x8000_0000, 9_999_950),
                (0x00, 0x00, 0x00),
                "0 0 0.000 N 0 0 0.000 E -0.50m 0.00m 0.00m 0.00m",
            ),
            // the equator, the prime meridian and the sea level, which are
            // north, east and above the sea
            (
                (0x8000_0000, 0x8000_0000, 10_000_000),
                (0x00, 0x00, 0x00),
                "0 0 0.000 N 0 0 0.000 E 0.00m 0.00m 0.00m 0.00m",
            ),
            // the poles, the antimeridian, the lowest and highest altitudes,
            // and the largest precision
            (
                (1823483648, 1499483648, 0),
                (0x99, 0x99, 0x99),
                "90 0 0.000 S 180 0 0.000 W -100000.00m 90000000m 90000000m 90000000m",
            ),
            (
                (2471483648, 2795483648, u32::MAX),
                (0x12, 0x12, 0x12),
                "90 0 0.000 N 180 0 0.000 E 42849672.95m 1m 1m 1m",
            ),
        ];
        for ((latitude, longitude, altitude), (size, hp, vp), printed) in cases {
            // format a record of the case and compare with dig
            let loc = data::Loc {
                size,
                horizontal_precision: hp,
                vertical_precision: vp,
                latitude,
                longitude,
                altitude,
            };
            assert_eq!(fmt(&loc), printed);
        }
    }

    // Exercises GPOS, printed as dig does: the latitude, the longitude and
    // the altitude in quotes, with the escapes of TXT text, in the order of
    // the record. Simulates the example of RFC 1712 and strings that a
    // server controls.
    #[test]
    fn gpos_prints_like_dig() {
        let cases = [
            // the example of RFC 1712 section 4
            (
                "-32.6882",
                "116.8652",
                "10.0",
                r#""-32.6882" "116.8652" "10.0""#,
            ),
            // a double quote, a backslash and ESC
            ("\"1\"", "2\\", "\x1b3", r#""\"1\"" "2\\" "\0273""#),
        ];
        for (latitude, longitude, altitude, printed) in cases {
            // format a record of the case and compare with dig
            let gpos = data::Gpos {
                latitude: latitude.as_bytes().to_vec(),
                longitude: longitude.as_bytes().to_vec(),
                altitude: altitude.as_bytes().to_vec(),
            };
            assert_eq!(fmt(&gpos), printed);
        }
    }

    // Exercises RESINFO, printed as dig does: every key, with its value
    // after = when it has one, as a string in quotes with the escapes of TXT
    // text. Simulates the answer of a public resolver, and keys and values
    // that a server controls.
    #[test]
    fn resinfo_prints_like_dig() {
        let pair = |key: &[u8], value: Option<&[u8]>| data::ResinfoPair {
            key: key.to_vec(),
            value: value.map(<[u8]>::to_vec),
        };
        let cases = [
            // the keys of RFC 9606 section 5, a key alone and two with values
            (
                vec![
                    pair(b"qnamemin", None),
                    pair(b"exterr", Some(b"15,16,17".as_slice())),
                    pair(
                        b"infourl",
                        Some(b"https://resolver.example.com/guide".as_slice()),
                    ),
                ],
                r#""qnamemin" "exterr=15,16,17" "infourl=https://resolver.example.com/guide""#,
            ),
            // an empty value, a value with = and one with a double quote and
            // ESC, and a key with a space, a double quote and ESC
            (
                vec![
                    pair(b"k", Some(b"".as_slice())),
                    pair(b"k", Some(b"a=b".as_slice())),
                    pair(b"k", Some(b"a=\"\x1b".as_slice())),
                    pair(b"a b\"\x1b", None),
                ],
                r#""k=" "k=a=b" "k=a=\"\027" "a b\"\027""#,
            ),
        ];
        for (pairs, printed) in cases {
            // format a record of the case and compare with dig
            let resinfo = data::Resinfo { pairs };
            assert_eq!(fmt(&resinfo), printed);
        }
    }

    // Exercises CERT, printed as dig does: the type and the algorithm by
    // their mnemonics, or as numbers when they have none, the key tag, and
    // the certificate in base64 with a space after every 56 characters.
    // Simulates certificates of every type and algorithm that has a
    // mnemonic, and of some that have none.
    #[test]
    fn cert_prints_like_dig() {
        let cert = |cert_type: u16, algorithm: u8, certificate: &[u8]| data::Cert {
            cert_type: cert_type.into(),
            key_tag: 12345,
            algorithm: algorithm.into(),
            certificate: certificate.to_vec(),
        };
        let types = [
            (1, "PKIX"),
            (2, "SPKI"),
            (3, "PGP"),
            (4, "IPKIX"),
            (5, "ISPKI"),
            (6, "IPGP"),
            (7, "ACPKIX"),
            (8, "IACPKIX"),
            (253, "URI"),
            (254, "OID"),
            (0, "0"),
            (9, "9"),
            (255, "255"),
            (65535, "65535"),
        ];
        for (cert_type, mnemonic) in types {
            // format a record of the type and compare with dig
            let printed = format!("{mnemonic} 12345 RSASHA256 AQID");
            assert_eq!(fmt(&cert(cert_type, 8, b"\x01\x02\x03")), printed);
        }
        let algorithms = [
            (0, "0"),
            (1, "RSAMD5"),
            (2, "DH"),
            (3, "DSA"),
            (4, "4"),
            (5, "RSASHA1"),
            (6, "NSEC3DSA"),
            (7, "NSEC3RSASHA1"),
            (8, "RSASHA256"),
            (9, "9"),
            (10, "RSASHA512"),
            (12, "ECCGOST"),
            (13, "ECDSAP256SHA256"),
            (14, "ECDSAP384SHA384"),
            (15, "ED25519"),
            (16, "ED448"),
            (17, "17"),
            (252, "INDIRECT"),
            (253, "PRIVATEDNS"),
            (254, "PRIVATEOID"),
            (255, "255"),
        ];
        for (algorithm, mnemonic) in algorithms {
            // format a record of the algorithm and compare with dig
            let printed = format!("PKIX 12345 {mnemonic} AQID");
            assert_eq!(fmt(&cert(1, algorithm, b"\x01\x02\x03")), printed);
        }
        // format a certificate longer than one split and compare with dig
        let printed = format!("PGP 12345 ED25519 {} AAAA", "A".repeat(56));
        assert_eq!(fmt(&cert(3, 15, &[0; 45])), printed);
    }

    // Exercises KEY, printed as dig does: the flags, the protocol and the
    // algorithm as numbers, and the key in base64 with a space after every
    // 56 characters, when the record holds one. Simulates a key of SIG(0),
    // and records with the "no key" flags with and without a key.
    #[test]
    fn key_prints_like_dig() {
        let cases: [(u16, &[u8], &str); 4] = [
            // a key of SIG(0), longer than one split
            (
                512,
                &[0; 45],
                "512 3 13 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA AAAA",
            ),
            // the "no key" flags, both bits of 0xc000
            (0xc000, b"", "49152 3 13"),
            // the "no key" flags with a key, which dig 9.20 refuses and BIND
            // prints on its main branch
            (0xc100, b"\x01\x02\x03", "49408 3 13 AQID"),
            // one bit of 0xc000 is not "no key"
            (0x4000, b"\x01\x02\x03", "16384 3 13 AQID"),
        ];
        for (flags, public_key, printed) in cases {
            // format a record of the case and compare with dig
            let key = data::Key {
                flags: flags.into(),
                protocol: 3,
                algorithm: 13.into(),
                public_key: public_key.to_vec(),
            };
            assert_eq!(fmt(&key), printed);
        }
    }

    // Exercises IPSECKEY, printed as dig does: the precedence, the gateway
    // type and the algorithm as numbers, the gateway, and the key in base64
    // with a space after every 56 characters. Simulates every type of
    // gateway, and a record without a key, which RFC 4025 allows and dig
    // 9.20 refuses.
    #[test]
    fn ipseckey_prints_like_dig() {
        let cases = [
            // no gateway, a key longer than one split
            (
                data::IpseckeyGateway::None,
                vec![0; 45],
                "10 0 2 . AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA AAAA",
            ),
            // an IPv4 gateway, the one of the examples of RFC 4025 section 3.2
            (
                data::IpseckeyGateway::Ipv4("192.0.2.38".parse().unwrap()),
                vec![1, 2, 3],
                "10 1 2 192.0.2.38 AQID",
            ),
            // an IPv6 gateway
            (
                data::IpseckeyGateway::Ipv6("2001:db8::1".parse().unwrap()),
                vec![1, 2, 3],
                "10 2 2 2001:db8::1 AQID",
            ),
            // a gateway name
            (
                data::IpseckeyGateway::Name(name("gw.example.")),
                vec![1, 2, 3],
                "10 3 2 gw.example. AQID",
            ),
            // no key, printed without one
            (
                data::IpseckeyGateway::Ipv4("192.0.2.3".parse().unwrap()),
                vec![],
                "10 1 2 192.0.2.3",
            ),
        ];
        for (gateway, public_key, printed) in cases {
            // format a record of the case and compare
            let ipseckey = data::Ipseckey {
                precedence: 10,
                gateway,
                algorithm: 2.into(),
                public_key,
            };
            assert_eq!(fmt(&ipseckey), printed);
        }
    }

    // Exercises DHCID, printed as dig does: the data in base64 with a space
    // after every 56 characters. Simulates the example of RFC 4701 section
    // 3.6, and data longer than one split.
    #[test]
    fn dhcid_prints_like_dig() {
        // decode the example and format a record that holds it, and compare
        // with dig
        let printed = "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=";
        let dhcid = data::Dhcid {
            data: Base64Engine.decode(printed).unwrap(),
        };
        assert_eq!(fmt(&dhcid), printed);

        // format data longer than one split and compare with dig
        let dhcid = data::Dhcid { data: vec![0; 45] };
        let printed = format!("{} AAAA", "A".repeat(56));
        assert_eq!(fmt(&dhcid), printed);
    }

    // Exercises OPENPGPKEY, printed as dig does: the key in base64 with a
    // space after every 56 characters. Simulates a short key and one longer
    // than one split.
    #[test]
    fn openpgpkey_prints_like_dig() {
        let cases: [(&[u8], &str); 2] = [
            // a key shorter than one split
            (b"\x01\x02\x03", "AQID"),
            // a key longer than one split
            (
                &[0; 45],
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA AAAA",
            ),
        ];
        for (public_key, printed) in cases {
            // format a record of the case and compare with dig
            let openpgpkey = data::Openpgpkey {
                public_key: public_key.to_vec(),
            };
            assert_eq!(fmt(&openpgpkey), printed);
        }
    }

    // Exercises SMIMEA, printed as TLSA, as dig does: the certificate usage,
    // the selector and the matching type as numbers, and the certificate
    // association data in uppercase hex with a space after every 56 digits.
    // Simulates the SHA-256 digest of a public key.
    #[test]
    fn smimea_prints_like_tlsa() {
        // format a record and compare with dig
        let smimea = data::Smimea {
            certificate_usage: 3.into(),
            selector: 1.into(),
            matching_type: 1.into(),
            association_data: (0..32).collect(),
        };
        assert_eq!(
            fmt(&smimea),
            "3 1 1 000102030405060708090A0B0C0D0E0F101112131415161718191A1B 1C1D1E1F"
        );
    }

    // Exercises HIP, printed as dig does: the algorithm as a number, the HIT
    // in uppercase hex and the key in base64, neither split, and the
    // rendezvous servers. Simulates records with and without rendezvous
    // servers, whose HIT and key are longer than one split.
    #[test]
    fn hip_prints_like_dig() {
        let cases = [
            // two rendezvous servers
            (
                vec![name("rvs1.example."), name("rvs2.example.")],
                format!(
                    "2 000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F {} rvs1.example. rvs2.example.",
                    "A".repeat(60)
                ),
            ),
            // no rendezvous servers
            (
                vec![],
                format!(
                    "2 000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F {}",
                    "A".repeat(60)
                ),
            ),
        ];
        for (rendezvous_servers, printed) in cases {
            // format a record of the case and compare with dig
            let hip = data::Hip {
                hit: (0..32).collect(),
                algorithm: 2.into(),
                public_key: vec![0; 45],
                rendezvous_servers,
            };
            assert_eq!(fmt(&hip), printed);
        }
    }

    // Exercises URI, printed as dig does: the priority and the weight, and
    // the target in quotes, with the escapes of TXT text. Simulates the
    // example of RFC 7553 and a target that a server controls.
    #[test]
    fn uri_prints_like_dig() {
        let cases: [(u16, u16, &[u8], &str); 2] = [
            // the example of RFC 7553 section 5.1
            (
                10,
                1,
                b"ftp://ftp1.example.com/public",
                r#"10 1 "ftp://ftp1.example.com/public""#,
            ),
            // a double quote, a backslash and ESC
            (
                65535,
                65535,
                b"https://example.com/a\"b\\c\x1b",
                r#"65535 65535 "https://example.com/a\"b\\c\027""#,
            ),
        ];
        for (priority, weight, target, printed) in cases {
            // format a record of the case and compare with dig
            let uri = data::Uri {
                priority,
                weight,
                target: target.to_vec(),
            };
            assert_eq!(fmt(&uri), printed);
        }
    }

    // Exercises NSAP, printed as dig does: 0x and the address in lowercase
    // hex, not split. Simulates an example of RFC 1706 section 7, and an
    // address longer than the 56 digits after which hex is split elsewhere.
    #[test]
    fn nsap_prints_like_dig() {
        // format the example and compare with dig
        let nsap = data::Nsap {
            address:
                b"\x47\x00\x05\x80\x00\x5a\x00\x00\x00\x00\x01\xe1\x33\xff\xff\xff\x00\x01\x62\x00"
                    .to_vec(),
        };
        assert_eq!(fmt(&nsap), "0x47000580005a0000000001e133ffffff00016200");

        // format an address of 30 octets and compare with dig
        let nsap = data::Nsap {
            address: vec![0xab; 30],
        };
        assert_eq!(fmt(&nsap), format!("0x{}", "ab".repeat(30)));
    }

    // Exercises APL, printed as dig does: every item as its family, the
    // address and the prefix, with ! before a negated one, and a record with
    // an item of a family other than IPv4 and IPv6 in the generic form of RFC
    // 3597. Simulates the first example of RFC 3123 section 8, IPv6 items,
    // an empty record, and a record with an item of an unknown family.
    #[test]
    fn apl_prints_like_dig() {
        let item = |negation, prefix, address| data::AplItem {
            negation,
            prefix,
            address,
        };
        let ipv4 = |s: &str| data::AplAddress::Ipv4(s.parse().unwrap());
        let ipv6 = |s: &str| data::AplAddress::Ipv6(s.parse().unwrap());
        let cases = [
            // the first example of RFC 3123 section 8
            (
                vec![
                    item(false, 21, ipv4("192.168.32.0")),
                    item(true, 28, ipv4("192.168.38.0")),
                ],
                "1:192.168.32.0/21 !1:192.168.38.0/28",
            ),
            // IPv6, and an IPv4 address of no octets
            (
                vec![
                    item(false, 32, ipv6("2001:db8::")),
                    item(true, 8, ipv6("ff00::")),
                    item(false, 0, ipv4("0.0.0.0")),
                ],
                "2:2001:db8::/32 !2:ff00::/8 1:0.0.0.0/0",
            ),
            // no items
            (vec![], ""),
            // an item of family 3 makes the whole record generic: the family,
            // the prefix, the negation bit and the length, and the data of
            // every item, an IPv6 address and one of no octets among them
            (
                vec![
                    item(false, 21, ipv4("192.168.32.0")),
                    item(
                        true,
                        8,
                        data::AplAddress::Other {
                            family: 3,
                            data: vec![0xab, 0xcd],
                        },
                    ),
                    item(false, 32, ipv6("2001:db8::")),
                    item(true, 0, ipv4("0.0.0.0")),
                ],
                "\\# 25 00011503C0A82000030882ABCD0002200420010DB800010080",
            ),
        ];
        for (items, printed) in cases {
            // format a record of the case and compare with dig
            let apl = data::Apl { items };
            assert_eq!(fmt(&apl), printed);
        }
    }

    // Exercises CSYNC, printed as dig does: the SOA serial and the flags as
    // numbers, and the types of the bitmap by name. Simulates the example of
    // RFC 7477 section 2.2 and a record with an empty bitmap.
    #[test]
    fn csync_prints_like_dig() {
        let cases = [
            // the example of RFC 7477 section 2.1.3
            (66, 3, vec![Type::A, Type::NS, Type::AAAA], "66 3 A NS AAAA"),
            // an empty bitmap and a type that rsdns does not name
            (1, 0, vec![], "1 0"),
            (
                4294967295,
                65535,
                vec![Type::from(1234)],
                "4294967295 65535 TYPE1234",
            ),
        ];
        for (soa_serial, flags, types, printed) in cases {
            // format a record of the case and compare with dig
            let csync = data::Csync {
                soa_serial,
                flags: flags.into(),
                types,
            };
            assert_eq!(fmt(&csync), printed);
        }
    }

    // Exercises ZONEMD, printed as dig does: the serial, the scheme and the
    // hash algorithm as numbers, and the digest in uppercase hex with a
    // space after every 56 digits. Simulates a SHA-384 digest and a scheme
    // and algorithm that have no name.
    #[test]
    fn zonemd_prints_like_dig() {
        let cases = [
            // a SHA-384 digest, longer than one split
            (
                2018031500,
                1,
                1,
                (0..48).collect::<Vec<u8>>(),
                "2018031500 1 1 000102030405060708090A0B0C0D0E0F101112131415161718191A1B \
                 1C1D1E1F202122232425262728292A2B2C2D2E2F",
            ),
            // a scheme and an algorithm with no name
            (
                1,
                200,
                200,
                (0..12).collect(),
                "1 200 200 000102030405060708090A0B",
            ),
        ];
        for (serial, scheme, hash_algorithm, digest, printed) in cases {
            // format a record of the case and compare with dig
            let zonemd = data::Zonemd {
                serial,
                scheme: scheme.into(),
                hash_algorithm: hash_algorithm.into(),
                digest,
            };
            assert_eq!(fmt(&zonemd), printed);
        }
    }

    // Exercises DSYNC, printed as dig does: the type by name, the scheme by
    // its mnemonic or as a number when it has none, the port and the target.
    // Simulates the example of RFC 9859 and a type and a scheme that have no
    // name.
    #[test]
    fn dsync_prints_like_dig() {
        let cases = [
            // the CDS example of RFC 9859 section 2.3
            (
                Type::CDS,
                1,
                5359,
                "cds-scanner.example.net.",
                "CDS NOTIFY 5359 cds-scanner.example.net.",
            ),
            // a type and a scheme with no name, and the root name
            (Type::from(65000), 200, 0, ".", "TYPE65000 200 0 ."),
        ];
        for (rrtype, scheme, port, target, printed) in cases {
            // format a record of the case and compare with dig
            let dsync = data::Dsync {
                rrtype,
                scheme: scheme.into(),
                port,
                target: name(target),
            };
            assert_eq!(fmt(&dsync), printed);
        }
    }

    // Exercises NID and L64, printed as dig does: the preference, and the
    // node identifier or the locator as four groups of lowercase hex without
    // leading zeros. Simulates the examples of RFC 6742 sections 2.1.3 and
    // 2.3.3, and the bounds of a group.
    #[test]
    fn nid_and_l64_print_like_dig() {
        let cases = [
            // the NID example of RFC 6742 section 2.1.3
            (10, 0x0014_4fff_ff20_ee64, "10 14:4fff:ff20:ee64"),
            // the L64 example of RFC 6742 section 2.3.3
            (10, 0x2001_0db8_1140_1000, "10 2001:db8:1140:1000"),
            // groups of zero and of ffff
            (65535, 0x0000_ffff_0000_0001, "65535 0:ffff:0:1"),
        ];
        for (preference, v, printed) in cases {
            // format a NID record and an L64 record of the case and compare
            // with dig
            let nid = data::Nid {
                preference,
                node_id: v,
            };
            assert_eq!(fmt(&nid), printed);
            let l64 = data::L64 {
                preference,
                locator64: v,
            };
            assert_eq!(fmt(&l64), printed);
        }
    }

    // Exercises L32 and LP, printed as dig does: the preference, and the
    // locator as an IPv4 address or the name of the locators. Simulates the
    // examples of RFC 6742 sections 2.2.3 and 2.4.3.
    #[test]
    fn l32_and_lp_print_like_dig() {
        // format an L32 record and compare with dig
        let l32 = data::L32 {
            preference: 10,
            locator32: "10.1.2.0".parse().unwrap(),
        };
        assert_eq!(fmt(&l32), "10 10.1.2.0");
        // format an LP record and compare with dig
        let lp = data::Lp {
            preference: 10,
            fqdn: name("l64-subnet1.example.com."),
        };
        assert_eq!(fmt(&lp), "10 l64-subnet1.example.com.");
    }

    // Exercises EUI48 and EUI64, printed as dig does: the octets in
    // lowercase hex joined by -. Simulates the examples of RFC 7043.
    #[test]
    fn eui_prints_like_dig() {
        // format an EUI48 record and compare with dig
        let eui48 = data::Eui48 {
            address: [0x00, 0x00, 0x5e, 0x00, 0x53, 0x2a],
        };
        assert_eq!(fmt(&eui48), "00-00-5e-00-53-2a");
        // format an EUI64 record and compare with dig
        let eui64 = data::Eui64 {
            address: [0x00, 0x00, 0x5e, 0xef, 0x10, 0x00, 0x00, 0x2a],
        };
        assert_eq!(fmt(&eui64), "00-00-5e-ef-10-00-00-2a");
    }

    // Exercises MD, MF, MB, MG, MR and MINFO, printed as dig does: their
    // names. Simulates records of the obsolete types of RFC 1035.
    #[test]
    fn obsolete_names_print_like_dig() {
        // format a record of every type and compare with dig
        let madname = || name("madname.example.");
        assert_eq!(fmt(&data::Md { madname: madname() }), "madname.example.");
        assert_eq!(fmt(&data::Mf { madname: madname() }), "madname.example.");
        assert_eq!(fmt(&data::Mb { madname: madname() }), "madname.example.");
        let mg = data::Mg {
            mgmname: name("mgmname.example."),
        };
        assert_eq!(fmt(&mg), "mgmname.example.");
        let mr = data::Mr {
            newname: name("newname.example."),
        };
        assert_eq!(fmt(&mr), "newname.example.");
        let minfo = data::Minfo {
            rmailbx: name("rmailbx.example."),
            emailbx: name("emailbx.example."),
        };
        assert_eq!(fmt(&minfo), "rmailbx.example. emailbx.example.");
    }

    // Exercises NULL, printed as dig does: in the generic form of RFC 3597,
    // in uppercase hex with a space after every 56 digits. Simulates empty
    // data, a few octets and data longer than one split.
    #[test]
    fn null_prints_like_dig() {
        let cases = [
            // empty data
            (vec![], "\\# 0"),
            // a few octets
            (vec![0x01, 0x02, 0xfe, 0xff], "\\# 4 0102FEFF"),
            // data longer than one split
            (
                (0..29).collect(),
                "\\# 29 000102030405060708090A0B0C0D0E0F101112131415161718191A1B 1C",
            ),
        ];
        for (anything, printed) in cases {
            // format a record of the case and compare with dig
            let null = data::Null { anything };
            assert_eq!(fmt(&null), printed);
        }
    }

    // Exercises WKS, printed as dig does: the address, the protocol as a
    // number, and the number of every port that the bitmap holds, and the
    // bitmaps that dig refuses. Simulates the services of a host, an empty
    // bitmap, the highest port, and bitmaps too long or ending in a zero
    // octet.
    #[test]
    fn wks_prints_like_dig() {
        // set the bits of ports 21, 25, 80 and 443 in a bitmap
        let mut services = vec![0; 56];
        for port in [21, 25, 80, 443] {
            services[port / 8] |= 0x80 >> (port % 8);
        }
        let cases = [
            // ports 21, 25, 80 and 443 of TCP
            (6, services, "192.0.2.1 6 21 25 80 443"),
            // port 0 and no other
            (17, vec![0x80], "192.0.2.1 17 0"),
            // an empty bitmap
            (6, vec![], "192.0.2.1 6"),
            // port 65535, in the last octet of the longest bitmap
            (6, [vec![0; 8191], vec![0x01]].concat(), "192.0.2.1 6 65535"),
        ];
        for (protocol, bitmap, printed) in cases {
            // format a record of the case and compare with dig
            let wks = data::Wks {
                address: "192.0.2.1".parse().unwrap(),
                protocol,
                bitmap,
            };
            assert_eq!(fmt(&wks), printed);
        }

        for bitmap in [[vec![0; 8192], vec![0x01]].concat(), vec![0x80, 0]] {
            // a bitmap longer than 8192 octets or one that ends in a zero
            // octet fails as malformed, as dig refuses it
            let wks = data::Wks {
                address: "192.0.2.1".parse().unwrap(),
                protocol: 6,
                bitmap,
            };
            let err = RDataFmt::fmt(&mut String::new(), &wks)
                .err()
                .map(|e| e.to_string());
            assert_eq!(err.as_deref(), Some("record data is malformed"));
        }
    }

    // Exercises X25 and ISDN, printed as dig does: the PSDN address, and the
    // ISDN address with its subaddress when it has one, in quotes with the
    // escapes of TXT text. Simulates the examples of RFC 1183 sections 3.1
    // and 3.2, and strings that a server controls.
    #[test]
    fn x25_and_isdn_print_like_dig() {
        // the example of RFC 1183 section 3.1
        let x25 = data::X25 {
            psdn_address: b"311061700956".to_vec(),
        };
        assert_eq!(fmt(&x25), r#""311061700956""#);

        let cases = [
            // the examples of RFC 1183 section 3.2, with and without a
            // subaddress
            (
                b"150862028003217".as_slice(),
                Some(b"004".as_slice()),
                r#""150862028003217" "004""#,
            ),
            (b"150862028003217".as_slice(), None, r#""150862028003217""#),
            // a double quote and ESC in either string
            (
                b"1\"2".as_slice(),
                Some(b"\x1b".as_slice()),
                r#""1\"2" "\027""#,
            ),
        ];
        for (isdn_address, sa, printed) in cases {
            // format a record of the case and compare with dig
            let isdn = data::Isdn {
                isdn_address: isdn_address.to_vec(),
                sa: sa.map(<[u8]>::to_vec),
            };
            assert_eq!(fmt(&isdn), printed);
        }
    }

    // Exercises NINFO, AVC and WALLET, which dig prints as TXT: every string
    // in quotes with the escapes of TXT text. Simulates text of an
    // application name and class, a currency and its address, and strings
    // that a server controls.
    #[test]
    fn ninfo_avc_and_wallet_print_like_txt() {
        // NINFO text with a double quote, and a second string
        let ninfo = data::Ninfo {
            strings: vec![b"info \"quoted\"".to_vec(), b"more".to_vec()],
        };
        assert_eq!(fmt(&ninfo), r#""info \"quoted\"" "more""#);

        // AVC text of an application name and class, in two strings
        let avc = data::Avc {
            strings: vec![b"app-name:WOLFGANG".to_vec(), b"|app-class:OAM".to_vec()],
        };
        assert_eq!(fmt(&avc), r#""app-name:WOLFGANG" "|app-class:OAM""#);

        let cases: [(&[&[u8]], &str); 3] = [
            // a currency and its address
            (
                &[b"BTC", b"1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"],
                r#""BTC" "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa""#,
            ),
            // one string alone
            (&[b"BTC"], r#""BTC""#),
            // an empty string, and one with a backslash and ESC
            (&[b"", b"a\\\x1b"], r#""" "a\\\027""#),
        ];
        for (strings, printed) in cases {
            // format a record of the case and compare with dig
            let wallet = data::Wallet {
                strings: strings.iter().map(|s| s.to_vec()).collect(),
            };
            assert_eq!(fmt(&wallet), printed);
        }
    }

    // Exercises RT, printed as dig does: the preference and the name of the
    // intermediate host. Simulates the example of RFC 1183 section 3.3 and a
    // record of another preference.
    #[test]
    fn rt_prints_like_dig() {
        for (preference, host, printed) in [
            (2, "Relay.Prime.COM.", "2 Relay.Prime.COM."),
            (10, "NET.Prime.COM.", "10 NET.Prime.COM."),
        ] {
            // format a record of the case and compare with dig
            let rt = data::Rt {
                preference,
                intermediate_host: name(host),
            };
            assert_eq!(fmt(&rt), printed);
        }
    }

    // Exercises NSAP-PTR, printed as dig does: the name. Simulates the first
    // example of RFC 1348 and a name with a dot in a label.
    #[test]
    fn nsap_ptr_prints_like_dig() {
        for (owner, printed) in [
            ("foo.bar.com.", "foo.bar.com."),
            ("a\\.b.example.", "a\\.b.example."),
        ] {
            // format a record of the case and compare with dig
            let nsap_ptr = data::NsapPtr { owner: name(owner) };
            assert_eq!(fmt(&nsap_ptr), printed);
        }
    }

    // Exercises TALINK, printed as dig does: the previous and the next name.
    // Simulates records whose previous or next name is the root.
    #[test]
    fn talink_prints_like_dig() {
        for (previous, next, printed) in [
            (".", "h2.example.", ". h2.example."),
            ("h1.example.", ".", "h1.example. ."),
        ] {
            // format a record of the case and compare with dig
            let talink = data::Talink {
                previous_name: name(previous),
                next_name: name(next),
            };
            assert_eq!(fmt(&talink), printed);
        }
    }

    // Exercises SIG, printed as dig does: as RRSIG, but with the covered type
    // as a number, without the TYPE prefix, when dig has no mnemonic for it
    // or when it is 0, as in a SIG(0) record. Simulates a signature of A
    // records, one of a type without a mnemonic, and a SIG(0) record, with a
    // fixed clock.
    #[test]
    fn sig_prints_like_dig() {
        let now = 1_798_399_484;
        let signature: Vec<u8> = (1..=64).collect();
        let cases = [
            // a signature of the A records of example., which dig prints with
            // a space after 56 characters of base64
            (
                Type::A,
                15,
                2,
                3600,
                signature,
                "A 15 2 3600 20270101000000 20261201000000 12345 example. \
                 AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkq \
                 KywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==",
            ),
            // a type without a mnemonic
            (
                Type::from(65000),
                15,
                2,
                3600,
                vec![1, 2, 3],
                "65000 15 2 3600 20270101000000 20261201000000 12345 example. AQID",
            ),
            // type 0, of a SIG(0) record, which signs no records
            (
                Type::from(0),
                15,
                0,
                0,
                vec![1, 2, 3],
                "0 15 0 0 20270101000000 20261201000000 12345 example. AQID",
            ),
        ];
        for (type_covered, algorithm, labels, original_ttl, signature, printed) in cases {
            // format a record of the case with a fixed clock and compare
            // with dig
            let sig = data::Sig {
                type_covered,
                algorithm: algorithm.into(),
                labels,
                original_ttl,
                signature_expiration: 1_798_761_600,
                signature_inception: 1_796_083_200,
                key_tag: 12345,
                signer_name: name("example."),
                signature,
            };
            let mut s = String::new();
            write_sig(&mut s, &sig, now).expect("failed to format the record");
            assert_eq!(s, printed);
        }
    }

    // Exercises NXT, printed as dig does: the next domain name and the types,
    // each by its mnemonic, or as a number, without the TYPE prefix, when dig
    // has no mnemonic for it. Simulates the example of RFC 2535 section 5.4,
    // a bitmap with a type without a mnemonic, and one with NXT alone.
    #[test]
    fn nxt_prints_like_dig() {
        let cases = [
            (
                "medium.foo.nil.",
                vec![Type::A, Type::MX, Type::SIG, Type::NXT],
                "medium.foo.nil. A MX SIG NXT",
            ),
            (
                "example.",
                vec![Type::NS, Type::SOA, Type::NXT, Type::from(127)],
                "example. NS SOA NXT 127",
            ),
            ("big.foo.nil.", vec![Type::NXT], "big.foo.nil. NXT"),
        ];
        for (next, types, printed) in cases {
            // format a record of the case and compare with dig
            let nxt = data::Nxt {
                next_domain_name: name(next),
                types,
            };
            assert_eq!(fmt(&nxt), printed);
        }
    }

    // Exercises DLV and TA, which dig prints as DS: the key tag, the
    // algorithm and the digest type as numbers, and the digest in uppercase
    // hex with a space after every 56 digits. Simulates records with a
    // SHA-256 digest.
    #[test]
    fn dlv_and_ta_print_like_ds() {
        let digest: Vec<u8> = (1..=32).collect();
        let printed = "12345 13 2 0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C \
                       1D1E1F20";

        // a DLV record of the digest
        let dlv = data::Dlv {
            key_tag: 12345,
            algorithm: 13.into(),
            digest_type: 2.into(),
            digest: digest.clone(),
        };
        assert_eq!(fmt(&dlv), printed);

        // a TA record of the digest
        let ta = data::Ta {
            key_tag: 12345,
            algorithm: 13.into(),
            digest_type: 2.into(),
            digest,
        };
        assert_eq!(fmt(&ta), printed);
    }

    // Exercises RKEY, which dig prints as DNSKEY: the flags, the protocol
    // and the algorithm as numbers, and the key in base64 with a space after
    // every 56 characters. Simulates records of flags 0 and protocol 1, with
    // a long and with a short key.
    #[test]
    fn rkey_prints_like_dnskey() {
        let cases = [
            (
                Base64Engine
                    .decode(
                        "AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36Bp\
                         oncwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=",
                    )
                    .expect("failed to decode the key"),
                "0 1 8 AwEAAcFcGsaxxdgiuuGmCkVImy4h99CqT7jwY3pexPGcnUFtR2Fh36Bp \
                 oncwtkZ4cAgtvd4Qs8PkxUdp6p/DlUmObdk=",
            ),
            (vec![1, 2, 3], "0 1 8 AQID"),
        ];
        for (public_key, printed) in cases {
            // format a record of the case and compare with dig
            let rkey = data::Rkey {
                flags: 0,
                protocol: 1,
                algorithm: 8.into(),
                public_key,
            };
            assert_eq!(fmt(&rkey), printed);
        }
    }

    // Exercises A6, printed as dig does: the prefix length, the address
    // suffix unless the prefix length is 128, and the prefix name unless the
    // prefix length is 0. With prefix length 128, two spaces stand between
    // the prefix length and the name. Simulates the examples of RFC 2874
    // section 5.1.1, a prefix length of 64, and a prefix length of 128.
    #[test]
    fn a6_prints_like_dig() {
        let cases = [
            (
                64,
                "::1:2:3:4",
                Some("prefix.example."),
                "64 ::1:2:3:4 prefix.example.",
            ),
            (
                28,
                "0:1:ca00::",
                Some("C.NET.ALPHA-TLA.ORG."),
                "28 0:1:ca00:: C.NET.ALPHA-TLA.ORG.",
            ),
            (0, "2345:c0::", None, "0 2345:c0::"),
            (128, "::", Some("prefix.example."), "128  prefix.example."),
        ];
        for (prefix_len, address_suffix, prefix_name, printed) in cases {
            // format a record of the case and compare with dig
            let a6 = data::A6 {
                prefix_len,
                address_suffix: address_suffix.parse().unwrap(),
                prefix_name: prefix_name.map(name),
            };
            assert_eq!(fmt(&a6), printed);
        }
    }

    // Exercises AMTRELAY, printed as dig does: the precedence, the discovery
    // optional bit, the relay type and the relay, which is . when there is
    // none. A relay type that RFC 8777 does not define prints the whole
    // record in the generic form of RFC 3597. Simulates relays of every type
    // that RFC 8777 defines, one of them an example of its section 4.3.2,
    // and relays of an undefined type.
    #[test]
    fn amtrelay_prints_like_dig() {
        let cases = [
            (0, false, data::AmtrelayRelay::None, "0 0 0 ."),
            (
                10,
                false,
                data::AmtrelayRelay::Ipv4("203.0.113.15".parse().unwrap()),
                "10 0 1 203.0.113.15",
            ),
            (
                10,
                true,
                data::AmtrelayRelay::Ipv6("2001:db8::15".parse().unwrap()),
                "10 1 2 2001:db8::15",
            ),
            (
                128,
                true,
                data::AmtrelayRelay::Name(name("amtrelays.example.com.")),
                "128 1 3 amtrelays.example.com.",
            ),
            (
                10,
                true,
                data::AmtrelayRelay::Unknown(4, vec![1, 2]),
                "\\# 4 0A840102",
            ),
            (
                10,
                false,
                data::AmtrelayRelay::Unknown(127, vec![]),
                "\\# 2 0A7F",
            ),
        ];
        for (precedence, discovery_optional, relay, printed) in cases {
            // format a record of the case and compare with dig
            let amtrelay = data::Amtrelay {
                precedence,
                discovery_optional,
                relay,
            };
            assert_eq!(fmt(&amtrelay), printed);
        }
    }

    // Exercises EID and NIMLOC, printed as dig does: the data in uppercase
    // hex with a space after every 56 digits. dig refuses a record without
    // data, and ch4 fails on it. Simulates the first examples of
    // draft-ietf-nimrod-dns-01 section 3, an endpoint identifier longer than
    // 28 octets, and records without data.
    #[test]
    fn eid_and_nimloc_print_like_dig() {
        let cases = [
            (
                vec![0xe3, 0x2c, 0x6f, 0x78, 0x16, 0x3a, 0x93, 0x48],
                "E32C6F78163A9348",
            ),
            (
                (0..32).collect(),
                "000102030405060708090A0B0C0D0E0F101112131415161718191A1B \
                 1C1D1E1F",
            ),
        ];
        for (endpoint_identifier, printed) in cases {
            // format an EID record of the case and compare with dig
            let eid = data::Eid {
                endpoint_identifier,
            };
            assert_eq!(fmt(&eid), printed);
        }

        // format a NIMLOC record and compare with dig
        let nimloc = data::Nimloc {
            locator: vec![0x32, 0x25, 0x1a, 0x03, 0x00, 0x67],
        };
        assert_eq!(fmt(&nimloc), "32251A030067");

        // an EID and a NIMLOC record without data fail as malformed, as dig
        // refuses them
        let eid = data::Eid {
            endpoint_identifier: vec![],
        };
        let err = RDataFmt::fmt(&mut String::new(), &eid)
            .err()
            .map(|e| e.to_string());
        assert_eq!(err.as_deref(), Some("record data is malformed"));
        let nimloc = data::Nimloc { locator: vec![] };
        let err = RDataFmt::fmt(&mut String::new(), &nimloc)
            .err()
            .map(|e| e.to_string());
        assert_eq!(err.as_deref(), Some("record data is malformed"));
    }

    // Exercises ATMA, printed as dig does: an AESA address in lowercase hex
    // without spaces, and an E.164 address as + and its digits. dig refuses
    // an E.164 address that holds anything but digits, and ch4 prints it
    // with the escapes of a CAA tag. Simulates the AESA address and the
    // E.164 number of AF-DANS-0152.000 section 4.6, and an E.164 address
    // that a server controls.
    #[test]
    fn atma_prints_like_dig() {
        let aesa =
            b"\x39\x24\x6f\x00\x0e\x7c\x9c\x03\x12\x00\x01\x00\x01\x00\x00\x12\x34\x56\x78\x00";
        let cases = [
            (
                data::AtmaAddress::Aesa(aesa.to_vec()),
                "39246f000e7c9c03120001000100001234567800",
            ),
            (
                data::AtmaAddress::E164(b"3584001234567".to_vec()),
                "+3584001234567",
            ),
            (
                data::AtmaAddress::E164(b"1\x1b\"2".to_vec()),
                "+1\\027\\\"2",
            ),
        ];
        for (address, printed) in cases {
            // format a record of the case and compare with dig
            let atma = data::Atma { address };
            assert_eq!(fmt(&atma), printed);
        }
    }

    // Exercises HHIT and BRID, printed as dig does: the data in base64 with
    // a space after every 56 characters. Simulates records of 16 octets, and
    // a record longer than 42 octets.
    #[test]
    fn hhit_and_brid_print_like_dig() {
        let cases = [
            ((1..=16).collect::<Vec<u8>>(), "AQIDBAUGBwgJCgsMDQ4PEA=="),
            (
                (1..=64).collect(),
                "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkq \
                 KywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==",
            ),
        ];
        for (data, printed) in cases {
            // format an HHIT and a BRID record of the case and compare with
            // dig
            let hhit = data::Hhit { data: data.clone() };
            assert_eq!(fmt(&hhit), printed);
            let brid = data::Brid { data };
            assert_eq!(fmt(&brid), printed);
        }
    }

    // Exercises SINK, which dig reads as three octets and the data after
    // them, while rsdns reads two, the coding and the subcoding. ch4 prints
    // the coding, the subcoding and the first octet of the data as the three
    // numbers of dig, and the rest in base64 with a space after every 56
    // characters, when there is any. dig refuses a record of fewer than
    // three octets, and ch4 fails on it. Simulates records with and without
    // data after the three octets, and records too short for dig.
    #[test]
    fn sink_prints_like_dig() {
        let cases = [
            (1, 2, vec![3, 1, 2, 3, 4], "1 2 3 AQIDBA=="),
            (4, 5, vec![6], "4 5 6"),
            (
                65,
                2,
                [vec![0], (1..=64).collect()].concat(),
                "65 2 0 AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkq \
                 KywtLi8wMTIzNDU2Nzg5Ojs8PT4/QA==",
            ),
        ];
        for (coding, subcoding, data, printed) in cases {
            // format a record of the case and compare with dig
            let sink = data::Sink {
                coding,
                subcoding,
                data,
            };
            assert_eq!(fmt(&sink), printed);
        }

        // a record of two octets, the coding and the subcoding alone, fails
        // as malformed, as dig refuses it
        let sink = data::Sink {
            coding: 1,
            subcoding: 2,
            data: vec![],
        };
        let err = RDataFmt::fmt(&mut String::new(), &sink)
            .err()
            .map(|e| e.to_string());
        assert_eq!(err.as_deref(), Some("record data is malformed"));
    }

    // Exercises DOA, printed as dig does: the enterprise, the type and the
    // location as numbers, the media type in quotes with the escapes of TXT
    // text, and the data in base64 without spaces, or - when there is none.
    // Simulates a GIF image, a record without a media type and data, data
    // longer than 42 octets, and a media type that a server controls.
    #[test]
    fn doa_prints_like_dig() {
        let gif = Base64Engine
            .decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
            .expect("failed to decode the data");
        let cases = [
            (
                0,
                1,
                2,
                b"image/gif".as_slice(),
                gif,
                r#"0 1 2 "image/gif" R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7"#,
            ),
            (
                1234567,
                1234567,
                1,
                b"".as_slice(),
                vec![],
                r#"1234567 1234567 1 "" -"#,
            ),
            (
                0,
                1,
                2,
                b"x/\"y\x1b".as_slice(),
                (1..=60).collect(),
                r#"0 1 2 "x/\"y\027" AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8"#,
            ),
        ];
        for (enterprise, doa_type, location, media_type, data, printed) in cases {
            // format a record of the case and compare with dig
            let doa = data::Doa {
                enterprise,
                doa_type,
                location,
                media_type: media_type.to_vec(),
                data,
            };
            assert_eq!(fmt(&doa), printed);
        }
    }
}
