use crate::{
    errors::Result,
    fmt::rdata::{RDataFmt, RDataFormatter},
};
use rsdns::records::{RecordSet, data::RData};
use std::fmt::Write;

pub fn fmt_short<W, D>(w: &mut W, rrset: &RecordSet<D>) -> Result<()>
where
    W: Write,
    D: RData,
    RDataFmt: RDataFormatter<W, D>,
{
    for d in rrset.rdata.iter() {
        <RDataFmt as RDataFormatter<W, D>>::fmt(w, d)?;
        writeln!(w)?;
    }
    Ok(())
}
