use crate::errors::{Result, kind};
use base64::{Engine as _, engine::general_purpose::STANDARD as Base64Engine};
use jiff::Timestamp;
use rsdns::records::Type;
use serde::{Deserialize, Serialize};
use std::{
    fs::OpenOptions,
    net::SocketAddr,
    str::FromStr,
    time::{Duration, SystemTime},
};

#[derive(Serialize, Deserialize, Debug, Copy, Clone)]
pub struct EncodedTime {
    pub secs: i64,
    pub nanos: u32,
}

const NANOS_PER_SEC: i128 = 1_000_000_000;

impl From<SystemTime> for EncodedTime {
    fn from(st: SystemTime) -> Self {
        let ns = Timestamp::try_from(st)
            .expect("failed to convert a system time")
            .as_nanosecond();
        Self {
            secs: ns.div_euclid(NANOS_PER_SEC) as i64,
            nanos: ns.rem_euclid(NANOS_PER_SEC) as u32,
        }
    }
}

impl From<EncodedTime> for SystemTime {
    fn from(et: EncodedTime) -> Self {
        let nanos = i32::try_from(et.nanos).expect("failed to convert a timestamp");
        Timestamp::new(et.secs, nanos)
            .and_then(SystemTime::try_from)
            .expect("failed to convert a timestamp")
    }
}

#[derive(Serialize, Deserialize, Debug, Copy, Clone)]
pub struct EncodedDuration {
    pub secs: u64,
    pub nanos: u32,
}

impl From<Duration> for EncodedDuration {
    fn from(d: Duration) -> Self {
        Self {
            secs: d.as_secs(),
            nanos: d.subsec_nanos(),
        }
    }
}

impl From<EncodedDuration> for Duration {
    fn from(ed: EncodedDuration) -> Self {
        Duration::new(ed.secs, ed.nanos)
    }
}

#[derive(Serialize, Deserialize, Debug)]
pub struct EncodedMessage {
    pub data: String,
    pub qname: Option<String>,
    pub qtype: Option<String>,
    pub nameserver: Option<String>,
    pub timestamp: Option<EncodedTime>,
    pub duration: Option<EncodedDuration>,
}

impl EncodedMessage {
    pub fn encode(
        msg: &[u8],
        qname: Option<&str>,
        qtype: Option<Type>,
        nameserver: Option<SocketAddr>,
        ts: Option<SystemTime>,
        elapsed: Option<Duration>,
    ) -> Result<serde_json::Value> {
        let res = Self {
            data: Base64Engine.encode(msg),
            qname: qname.map(|s| s.to_string()),
            qtype: qtype.map(|t| t.to_string()),
            nameserver: nameserver.map(|ns| ns.to_string()),
            timestamp: ts.map(EncodedTime::from),
            duration: elapsed.map(EncodedDuration::from),
        };
        Ok(serde_json::to_value(res)?)
    }

    pub fn save_all(v: &[serde_json::Value], path: &str) -> Result<()> {
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        serde_json::to_writer_pretty(f, v)?;
        Ok(())
    }

    pub fn load_all(path: &str) -> Result<Vec<EncodedMessage>> {
        let f = OpenOptions::new().read(true).open(path)?;
        let v: Vec<EncodedMessage> = serde_json::from_reader(f)?;
        Ok(v)
    }

    pub fn qname(&self) -> Option<&str> {
        self.qname.as_deref()
    }

    pub fn qtype(&self) -> Option<Type> {
        if let Some(ref s) = self.qtype
            && let Ok(t) = Type::from_str(s)
        {
            return Some(t);
        }
        None
    }

    pub fn nameserver(&self) -> Option<SocketAddr> {
        if let Some(ref ns) = self.nameserver
            && let Ok(sa) = SocketAddr::from_str(ns)
        {
            return Some(sa);
        }
        None
    }

    pub fn msg(&self) -> Result<Vec<u8>> {
        Base64Engine
            .decode(&self.data)
            .map_err(|_| kind::JSON_BASE64.into())
    }

    pub fn time(&self) -> Option<SystemTime> {
        self.timestamp.map(|et| et.into())
    }

    pub fn elapsed(&self) -> Option<Duration> {
        self.duration.map(|d| d.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    // Exercises the secs/nanos pair that --save writes for a query time and
    // --read parses back, so that a file keeps its meaning across ch4 versions.
    // Simulates query times after, at and before the Unix epoch.
    #[test]
    fn encoded_time_round_trip() {
        let cases = [
            // after the epoch: whole seconds and their fraction, in the 100 ns
            // steps that SystemTime keeps on Windows
            (
                UNIX_EPOCH + Duration::new(1_766_181_600, 123_456_700),
                1_766_181_600,
                123_456_700,
            ),
            // the epoch itself
            (UNIX_EPOCH, 0, 0),
            // before the epoch: seconds round down, nanoseconds stay positive
            (UNIX_EPOCH - Duration::new(0, 500_000_000), -1, 500_000_000),
            (UNIX_EPOCH - Duration::new(2, 250_000_000), -3, 750_000_000),
        ];
        for (st, secs, nanos) in cases {
            // encode the time and check the stored pair
            let et = EncodedTime::from(st);
            assert_eq!((et.secs, et.nanos), (secs, nanos));
            // decode the pair and check the original time comes back
            assert_eq!(SystemTime::from(et), st);
        }
    }

    // Checks that a saved message that is not base64 fails, rather than reads
    // as an empty message. Simulates a damaged or hand-edited file.
    #[test]
    fn msg_fails_on_bad_base64() {
        let encoded = |data: &str| EncodedMessage {
            data: data.to_string(),
            qname: None,
            qtype: None,
            nameserver: None,
            timestamp: None,
            duration: None,
        };

        // base64 decodes to the message
        assert_eq!(encoded("AAEC").msg().unwrap(), [0, 1, 2]);

        // text that is not base64 fails
        let err = encoded("not base64!").msg().unwrap_err();
        assert_eq!(err.kind(), kind::JSON_BASE64);
    }
}
