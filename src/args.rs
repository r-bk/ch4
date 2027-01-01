use crate::errors::Result;
use clap::Parser;
use rsdns::{
    clients::{ClientConfig, EDns, ProtocolStrategy, Recursion},
    records::{Class, EdnsOption, EdnsOptionCode, Type, options::ClientSubnet},
};
use std::{
    io::Write,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    process::exit,
    str::FromStr,
    time::Duration,
};

#[allow(dead_code)]
pub mod bi {
    include!(concat!(env!("OUT_DIR"), "/built.rs"));
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Default)]
pub enum OutputFormat {
    #[default]
    Zone,
    ZoneRfc3597,
    Short,
    Rust,
}

#[derive(Debug, Parser)]
#[command(about = "DNS Client", version = env!("CH4_VERSION"))]
pub struct Args {
    #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
    #[arg(short, long)]
    bind_device: Option<String>,

    #[arg(short, long, default_value = "53")]
    port: u16,

    #[arg(
        short = 'l',
        long,
        default_value = "10000",
        help = "query lifetime (in msec)."
    )]
    query_lifetime: u64,

    #[arg(
        short = 't',
        long,
        default_value = "2000",
        help = "query timeout (in msec). Use 0 to disable."
    )]
    query_timeout: u64,

    #[arg(long, help = "Prints build information")]
    info: bool,

    #[arg(long, help = "Lists system nameservers")]
    list_nameservers: bool,

    #[arg(skip)]
    pub format: OutputFormat,

    #[arg(skip)]
    pub config: ClientConfig,

    #[arg(skip)]
    pub qtype: Option<Type>,

    #[arg(skip)]
    pub qclass: Class,

    #[arg(skip)]
    pub qnames: Vec<String>,

    #[arg(skip)]
    pub nameservers: Vec<String>,

    #[arg(short = 's', long = "save", help = "save responses to file")]
    pub save_path: Option<String>,

    #[arg(short = 'r', long = "read", help = "read responses from file")]
    pub read_path: Option<String>,

    #[arg(verbatim_doc_comment)]
    /// Positional arguments ...
    ///
    /// Positional arguments may be specified without any particular order.
    /// Arguments specified later take precedence.
    /// Arguments that are not recognized as special are treated as names
    /// to be queried.
    ///
    ///
    /// @<nameserver> - specifies the nameserver, by IP address or by name.
    ///                 A name is resolved by the resolver of the OS, and
    ///                 the first of its addresses is used.
    ///                 If not specified, the first nameserver from OS
    ///                 configuration is used.
    ///
    /// <qtype>       - query type (A, AAAA, NS ...).
    ///                 An argument matching any of the supported query types
    ///                 is considered as query type. Trailing dot can be
    ///                 used to disambiguate a query name (A.).
    ///
    /// <qclass>      - query class (IN, CH, HS ...). IN is used by default.
    ///                 An argument matching IN, CH, CHAOS, HS, HESIOD, NONE,
    ///                 RESERVED0 or CLASS<n> is considered as query class.
    ///                 ANY is considered as query type.
    ///                 Trailing dot can be used to disambiguate a query
    ///                 name (CH.).
    ///
    /// +udp          - sets the Udp protocol strategy. UDP is used by default.
    ///                 Truncated responses are retried using TCP.
    ///
    /// +tcp          - sets the Tcp protocol strategy.
    ///                 Only TCP is used for all queries.
    ///
    /// +notcp        - sets NoTcp protocol strategy. Only UDP is used.
    ///                 Truncated queries are returned as is, without retry.
    ///
    /// +[no]rec      - enables (disables) recursive query.
    ///                 Queries are recursive by default.
    ///
    /// +[no]adflag   - sets (clears) the AD flag in the query.
    ///                 The flag is set by default.
    ///
    /// +[no]cdflag   - sets (clears) the CD flag in the query.
    ///                 The flag is clear by default.
    ///
    /// +[no]dnssec   - sets (clears) the DO flag in the query, which asks
    ///                 for the DNSSEC records of the answer.
    ///                 Enables EDNS. The flag is clear by default.
    ///
    /// +[no]coflag   - sets (clears) the CO flag in the query, which asks
    ///                 a server with compact denial for NXDOMAIN rather
    ///                 than NOERROR when +dnssec is set.
    ///                 Takes no effect without EDNS.
    ///                 The flag is clear by default.
    ///
    /// +[no]short    - enables (disables) short output.
    ///                 When enabled, only record data is printed,
    ///                 one record on a line.
    ///
    /// +bufsize=#    - sets the EDNS0 max udp payload size [512, 65535].
    ///                 [default: 1232]
    ///
    /// +[no]edns[=#] - enables/disables EDNS0.
    ///                 Optionally, sets the EDNS version [0, 255].
    ///                 By default, EDNS is enabled with version 0.
    ///
    /// +[no]nsid     - asks (does not ask) the server for its identifier
    ///                 with the NSID option. Enables EDNS.
    ///
    /// +[no]subnet=addr[/#]
    ///               - sends (does not send) the edns-client-subnet option
    ///                 with the address and the source prefix length, which
    ///                 is the length of the address by default. 0 stands
    ///                 for 0.0.0.0/0. Enables EDNS.
    ///
    /// +[no]expire   - asks (does not ask) the server for the expire timer
    ///                 of the zone with the EXPIRE option.
    ///
    /// +[no]keepalive
    ///               - asks (does not ask) the server how long it keeps an
    ///                 idle TCP connection open, with the edns-tcp-keepalive
    ///                 option. Needs +tcp.
    ///
    /// +[no]cookie   - sends and checks (does not send) DNS cookies.
    ///                 Enables EDNS. Cookies are sent by default.
    ///
    /// +ednsopt=#[:hex]
    ///               - sends the EDNS option of the code, with the data in
    ///                 hex, empty by default. May be repeated.
    ///
    /// +noednsopt    - sends none of the options of +ednsopt.
    ///
    /// +[no]rust     - enables (disables) rust output.
    ///                 When enabled, prints the response as a Rust array.
    ///
    /// +[no]gen      - forces generic output (RFC 3597 s. 5) on all record
    ///                 types. By default, only unknown record types are
    ///                 formatted this way.
    pub positional: Vec<String>,
}

impl Args {
    pub fn get() -> Result<Args> {
        let mut args = Args::parse();

        if args.info {
            Args::show_info()?;
            exit(0);
        }

        if args.list_nameservers {
            Args::list_nameservers()?;
            exit(0);
        }

        args.parse_args()?;

        Ok(args)
    }

    pub fn cmd_line(&self) -> String {
        let mut pfx = String::new();
        if self.has_save_path() {
            pfx += &format!("--save {} ", self.save_path.as_deref().unwrap());
        }
        if self.has_read_path() {
            pfx += &format!("--read {} ", self.read_path.as_deref().unwrap());
        }
        format!("{}{}", pfx, self.positional.join(" "))
    }

    pub fn has_save_path(&self) -> bool {
        if let Some(ref path) = self.save_path {
            !path.is_empty()
        } else {
            false
        }
    }

    pub fn has_read_path(&self) -> bool {
        if let Some(ref path) = self.read_path {
            !path.is_empty()
        } else {
            false
        }
    }

    pub fn cookies_checked(&self) -> bool {
        self.config.dns_cookies() && !self.has_read_path()
    }

    pub fn qtype(&self) -> Type {
        self.qtype.unwrap()
    }

    fn show_info() -> Result<()> {
        let mut out = crate::fmt::stdout();
        writeln!(out, "build time:          {}", bi::BUILT_TIME_UTC)?;
        writeln!(out, "ch4 semver:          {}", bi::PKG_VERSION)?;
        writeln!(out, "rsdns semver:        {}", Self::find_rsdns_version())?;
        writeln!(
            out,
            "git hash:            {}",
            bi::GIT_COMMIT_HASH.unwrap_or("n/a")
        )?;

        writeln!(out, "compiler:            {}", bi::RUSTC)?;
        writeln!(out, "rustc:               {}", bi::RUSTC_VERSION)?;

        writeln!(
            out,
            "cargo features:      {}",
            bi::FEATURES_STR.to_lowercase()
        )?;
        writeln!(out, "cargo profile:       {}", bi::PROFILE)?;
        writeln!(out, "cargo target:        {}", bi::TARGET)?;
        writeln!(out, "endianness:          {}", bi::CFG_ENDIAN)?;
        writeln!(out, "pointer width:       {}", bi::CFG_POINTER_WIDTH)?;

        writeln!(out, "build system name:   {}", env!("CH4_SYSINFO_NAME"))?;
        writeln!(
            out,
            "build os version:    {}",
            env!("CH4_SYSINFO_OS_VERSION")
        )?;
        writeln!(
            out,
            "build cpu vendor:    {}",
            env!("CH4_SYSINFO_CPU_VENDOR")
        )?;
        writeln!(
            out,
            "build cpu brand:     {}",
            env!("CH4_SYSINFO_CPU_BRAND")
        )?;
        out.flush()?;
        Ok(())
    }

    fn find_rsdns_version() -> &'static str {
        for (pkg, version) in bi::DEPENDENCIES {
            if pkg == "rsdns" {
                return version;
            }
        }

        "n/a"
    }

    fn list_nameservers() -> Result<()> {
        let dns_servers = crate::os_nameservers()?;
        let mut out = crate::fmt::stdout();
        for addr in dns_servers.iter() {
            writeln!(out, "{addr}")?;
        }
        out.flush()?;
        Ok(())
    }

    fn parse_args(&mut self) -> Result<()> {
        let mut protocol_strategy = ProtocolStrategy::Udp;
        let mut nameserver_addr: Option<SocketAddr> = None;
        let mut recursion = Recursion::On;
        let mut authentic_data = true;
        let mut checking_disabled = false;
        let mut dnssec_ok = false;
        let mut compact_answers_ok = false;
        let mut qnames = Vec::new();
        let mut qtype = Type::A;
        let mut qclass = Class::IN;
        let mut format = OutputFormat::Zone;
        let mut edns_enabled = true;
        let mut edns_version: u8 = 0;
        let mut edns_udp_payload_size: u16 = 1232;
        let mut nsid = false;
        let mut subnet = None;
        let mut expire = false;
        let mut keepalive = false;
        let mut dns_cookies = true;
        let mut ednsopts = Vec::new();

        for a in self.positional.iter() {
            match a.as_str() {
                "+udp" => protocol_strategy = ProtocolStrategy::Udp,
                "+tcp" => protocol_strategy = ProtocolStrategy::Tcp,
                "+notcp" => protocol_strategy = ProtocolStrategy::NoTcp,
                "+rec" => recursion = Recursion::On,
                "+norec" => recursion = Recursion::Off,
                "+adflag" => authentic_data = true,
                "+noadflag" => authentic_data = false,
                "+cdflag" => checking_disabled = true,
                "+nocdflag" => checking_disabled = false,
                "+dnssec" => {
                    dnssec_ok = true;
                    edns_enabled = true
                }
                "+nodnssec" => dnssec_ok = false,
                "+coflag" => compact_answers_ok = true,
                "+nocoflag" => compact_answers_ok = false,
                "+short" => format = OutputFormat::Short,
                "+noshort" => format = OutputFormat::Zone,
                "+rust" => format = OutputFormat::Rust,
                "+norust" => format = OutputFormat::Zone,
                "+gen" => format = OutputFormat::ZoneRfc3597,
                "+nogen" => format = OutputFormat::Zone,
                "+noedns" => {
                    edns_enabled = false;
                    edns_version = 0
                }
                "+edns" => {
                    edns_enabled = true;
                    edns_version = 0
                }
                s if s.starts_with("+edns=") => {
                    edns_enabled = true;
                    edns_version = get_param_val(s)
                }
                s if s.starts_with("+bufsize=") => edns_udp_payload_size = get_param_val(s),
                "+nsid" => {
                    nsid = true;
                    edns_enabled = true
                }
                "+nonsid" => nsid = false,
                s if let Some(value) = s.strip_prefix("+subnet=") => {
                    let Some(data) = subnet_data(value) else {
                        eprintln!("bad option: {s}");
                        exit(1);
                    };
                    subnet = Some(data);
                    edns_enabled = true
                }
                "+nosubnet" => subnet = None,
                "+expire" => expire = true,
                "+noexpire" => expire = false,
                "+keepalive" => keepalive = true,
                "+nokeepalive" => keepalive = false,
                "+cookie" => {
                    dns_cookies = true;
                    edns_enabled = true
                }
                "+nocookie" => dns_cookies = false,
                s if let Some(value) = s.strip_prefix("+ednsopt=") => {
                    let Some(option) = ednsopt(value) else {
                        eprintln!("bad option: {s}");
                        exit(1);
                    };
                    ednsopts.push(option)
                }
                "+noednsopt" => ednsopts.clear(),
                "@" => {
                    eprintln!("no nameserver after @");
                    exit(1);
                }
                s if s.starts_with('@') => match (&s[1..], self.port).to_socket_addrs() {
                    Ok(mut addrs) => {
                        let Some(addr) = addrs.next() else {
                            eprintln!("failed to resolve nameserver {}: no address", &s[1..]);
                            exit(1);
                        };
                        self.nameservers.push(s[1..].to_string());
                        nameserver_addr = Some(addr)
                    }
                    Err(e) => {
                        eprintln!("failed to resolve nameserver {}: {e}", &s[1..]);
                        exit(1);
                    }
                },
                s if let Ok(t) = Type::from_str(&s.to_uppercase()) => qtype = t,
                s if let Some(class) = parse_class(s) => qclass = class,
                s => {
                    if s.starts_with('+') {
                        eprintln!("bad option: {s}");
                        exit(1);
                    }
                    qnames.push(a.clone())
                }
            }
        }

        self.format = format;

        if qtype == Type::OPT || (!qtype.is_data_type() && qtype != Type::ANY) {
            eprintln!("only data-type queries are supported or ANY: {qtype}");
            exit(1);
        }

        let nameserver = nameserver_addr.or_else(|| {
            let addr = crate::os_nameservers().ok()?.first().copied()?;
            Some(SocketAddr::from((addr, self.port)))
        });
        let Some(nameserver) = nameserver else {
            eprintln!("no nameservers");
            exit(1);
        };

        let edns_enabled = edns_enabled || dnssec_ok || subnet.is_some();
        let edns = if edns_enabled {
            EDns::On {
                version: edns_version,
                udp_payload_size: edns_udp_payload_size,
            }
        } else {
            EDns::Off
        };

        let mut options = Vec::new();
        if edns_enabled {
            if nsid {
                options.push(EdnsOption {
                    code: EdnsOptionCode::NSID,
                    data: &[],
                });
            }
            if let Some(ref data) = subnet {
                options.push(EdnsOption {
                    code: EdnsOptionCode::EDNS_CLIENT_SUBNET,
                    data,
                });
            }
            if expire {
                options.push(EdnsOption {
                    code: EdnsOptionCode::EDNS_EXPIRE,
                    data: &[],
                });
            }
            if keepalive {
                options.push(EdnsOption {
                    code: EdnsOptionCode::EDNS_TCP_KEEPALIVE,
                    data: &[],
                });
            }
            for (code, data) in ednsopts.iter() {
                options.push(EdnsOption { code: *code, data });
            }
        }

        #[allow(unused_mut)]
        let mut config = ClientConfig::with_nameserver(nameserver)
            .set_protocol_strategy(protocol_strategy)
            .set_recursion(recursion)
            .set_authentic_data(authentic_data)
            .set_checking_disabled(checking_disabled)
            .set_dnssec_ok(dnssec_ok)
            .set_compact_answers_ok(compact_answers_ok && edns_enabled)
            .set_query_timeout(if self.query_timeout > 0 {
                Some(Duration::from_millis(self.query_timeout))
            } else {
                None
            })
            .set_query_lifetime(Duration::from_millis(self.query_lifetime))
            .set_edns(edns)
            .set_edns_options(options)
            .set_dns_cookies(dns_cookies && edns_enabled);

        #[cfg(all(target_os = "linux", feature = "net-tokio", feature = "socket2"))]
        if let Some(ref bd) = self.bind_device {
            config = config.set_bind_device(Some(bd))?;
        }

        self.config = config;
        self.qtype = Some(qtype);
        self.qclass = qclass;
        self.qnames = qnames;

        Ok(())
    }
}

fn parse_class(s: &str) -> Option<Class> {
    match s.to_uppercase().as_str() {
        "IN" => Some(Class::IN),
        "CH" | "CHAOS" => Some(Class::CH),
        "HS" | "HESIOD" => Some(Class::HS),
        "NONE" => Some(Class::NONE),
        "RESERVED0" => Some(Class::from(0)),
        s => {
            let value = s.strip_prefix("CLASS")?;
            if !(1..=5).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            value.parse::<u16>().ok().map(Class::from)
        }
    }
}

fn subnet_data(value: &str) -> Option<Vec<u8>> {
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None if value == "0" => (value, Some(value)),
        None => (value, None),
    };
    let address: IpAddr = match address.parse() {
        Ok(address) => address,
        Err(_) if prefix.is_some() => {
            (1..=3).find_map(|n| format!("{address}{}", ".0".repeat(n)).parse().ok())?
        }
        Err(_) => return None,
    };
    let prefix = match prefix {
        Some(prefix) => prefix.parse().ok()?,
        None if address.is_ipv4() => 32,
        None => 128,
    };
    ClientSubnet::query_data(address, prefix).ok()
}

fn ednsopt(value: &str) -> Option<(EdnsOptionCode, Vec<u8>)> {
    let (code, hex) = value.split_once(':').unwrap_or((value, ""));
    let code: u16 = code.parse().ok()?;
    if hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let data = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Some((code.into(), data))
}

fn get_param_val<T: FromStr>(s: &str) -> T {
    if let Some(p) = s.split('=').nth(1)
        && let Ok(v) = T::from_str(p)
    {
        return v;
    }
    eprintln!("bad option: {s}");
    exit(1);
}

impl OutputFormat {
    pub fn is_rfc3597(self) -> bool {
        self == OutputFormat::ZoneRfc3597
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    // Reads the client configuration of a command line that names a
    // nameserver, so that the nameservers of the system are not read.
    fn config(opts: &[&str]) -> ClientConfig {
        let argv = ["ch4", "@127.0.0.1", "example.com"].iter().chain(opts);
        let mut args = Args::try_parse_from(argv).expect("failed to parse the arguments");
        args.parse_args().expect("failed to read the options");
        args.config
    }

    // Reads the address of the nameserver of a command line that names it as
    // server.
    fn nameserver(opts: &[&str]) -> SocketAddr {
        let argv = ["ch4"].iter().chain(opts).chain(&["example.com"]);
        let mut args = Args::try_parse_from(argv).expect("failed to parse the arguments");
        args.parse_args().expect("failed to read the options");
        args.config.nameserver()
    }

    // Exercises the nameserver, which ch4 reads as dig does: an IP address,
    // or a name that the resolver of the OS resolves, of which ch4 queries
    // the first address, at the port of -p. Simulates an IPv4 and an IPv6
    // address, an IPv6 address with a zone, an IPv4 address in the short
    // form on Linux, the name localhost, and the port 5353.
    #[test]
    fn nameserver_by_address_or_name() {
        // an IP address is read as it is, at port 53
        for addr in ["192.0.2.1", "2001:db8::1"] {
            let expected: IpAddr = addr.parse().expect("failed to parse the address");
            assert_eq!(
                nameserver(&[&format!("@{addr}")]),
                SocketAddr::from((expected, 53))
            );
        }

        // the zone of an IPv6 address is kept
        let SocketAddr::V6(addr) = nameserver(&["@fe80::1%1"]) else {
            panic!("the address is not an IPv6 address");
        };
        assert_eq!(
            (*addr.ip(), addr.scope_id()),
            ("fe80::1".parse().unwrap(), 1)
        );

        // an IPv4 address in the short form is read as the resolver of Linux
        // reads it, while the resolver of Windows refuses it
        #[cfg(target_os = "linux")]
        assert_eq!(
            nameserver(&["@8.8.8"]),
            SocketAddr::from(([8, 8, 0, 8], 53))
        );

        // a name is resolved to an address of it, at the port of -p
        let addr = nameserver(&["-p", "5353", "@localhost"]);
        assert!(addr.ip().is_loopback());
        assert_eq!(addr.port(), 5353);
    }

    // Reads the names, the type and the class of the query of a command line
    // that names a nameserver, so that the nameservers of the system are not
    // read.
    fn query(opts: &[&str]) -> (Vec<String>, Type, Class) {
        let argv = ["ch4", "@127.0.0.1"].iter().chain(opts);
        let mut args = Args::try_parse_from(argv).expect("failed to parse the arguments");
        args.parse_args().expect("failed to read the options");
        (args.qnames.clone(), args.qtype(), args.qclass)
    }

    // Exercises the class of the query, which ch4 reads as dig does: IN by
    // default, a class name or CLASS<n> in any case, a query type before a
    // class, and the last class of the command line. Simulates command lines
    // with every class name that dig reads, with words that dig reads as
    // names, and with ANY, which is a type and a class.
    #[test]
    fn query_class_follows_dig() {
        let names = |name: &str| vec![name.to_string()];

        // the class is IN by default
        assert_eq!(query(&["x"]), (names("x"), Type::A, Class::IN));

        // every class name that dig reads, in any case, and CLASS<n> with at
        // most five digits
        let classes = [
            ("in", 1),
            ("CH", 3),
            ("chaos", 3),
            ("hs", 4),
            ("Hesiod", 4),
            ("none", 254),
            ("reserved0", 0),
            ("class5", 5),
            ("class00005", 5),
            ("CLASS65535", 65535),
        ];
        for (word, class) in classes {
            assert_eq!(
                query(&["x", word]),
                (names("x"), Type::A, Class::from(class)),
                "{word}"
            );
        }

        // words that dig reads as names: CS, the obsolete name of class 2,
        // CLASS with no number, with a number above 65535 or with six digits,
        // and a class name with a trailing dot
        for word in ["cs", "class", "class65536", "class000005", "ch."] {
            assert_eq!(query(&[word]), (names(word), Type::A, Class::IN), "{word}");
        }

        // ANY is read as the query type, not as the class
        assert_eq!(query(&["x", "any"]), (names("x"), Type::ANY, Class::IN));

        // the class may come anywhere and the last one wins
        assert_eq!(
            query(&["ch", "txt", "x"]),
            (names("x"), Type::TXT, Class::CH)
        );
        assert_eq!(query(&["x", "hs", "ch"]), (names("x"), Type::A, Class::CH));
    }

    // Exercises the AD and CD flags of the query, which ch4 sets as dig does:
    // AD by default and CD on request. Simulates a command line without a flag
    // option, one with an option for each flag, and one where a later option
    // overrides an earlier one.
    #[test]
    fn query_flags_follow_dig() {
        // by default AD is set and CD is clear
        let conf = config(&[]);
        assert!(conf.authentic_data());
        assert!(!conf.checking_disabled());

        // +noadflag clears AD and +cdflag sets CD
        let conf = config(&["+noadflag", "+cdflag"]);
        assert!(!conf.authentic_data());
        assert!(conf.checking_disabled());

        // the last option of a flag wins
        let conf = config(&["+noadflag", "+adflag", "+cdflag", "+nocdflag"]);
        assert!(conf.authentic_data());
        assert!(!conf.checking_disabled());
    }

    // Exercises the DO and CO flags of the query, which ch4 sets as dig does:
    // on request only, with +dnssec enabling EDNS as it is read and keeping
    // it on after a later +noedns, and with CO dropped when EDNS is off.
    // Simulates command lines with and without the options, and with +noedns
    // before and after them.
    #[test]
    fn edns_flags_follow_dig() {
        let edns = |version| EDns::On {
            version,
            udp_payload_size: 1232,
        };

        // by default both flags are clear
        let conf = config(&[]);
        assert!(!conf.dnssec_ok());
        assert!(!conf.compact_answers_ok());
        assert_eq!(conf.edns(), edns(0));

        // +dnssec and +coflag set both flags
        let conf = config(&["+dnssec", "+coflag"]);
        assert!(conf.dnssec_ok());
        assert!(conf.compact_answers_ok());
        assert_eq!(conf.edns(), edns(0));

        // the last option of a flag wins
        let conf = config(&["+dnssec", "+nodnssec", "+coflag", "+nocoflag"]);
        assert!(!conf.dnssec_ok());
        assert!(!conf.compact_answers_ok());

        // +dnssec enables EDNS of version 0 whatever the order of +noedns
        for opts in [
            ["+edns=1", "+noedns", "+dnssec"],
            ["+dnssec", "+edns=1", "+noedns"],
        ] {
            let conf = config(&opts);
            assert!(conf.dnssec_ok());
            assert_eq!(conf.edns(), edns(0));
        }

        // +dnssec enables EDNS as it is read, so that a later +nodnssec
        // leaves EDNS on and +coflag sets the CO flag
        let conf = config(&["+noedns", "+dnssec", "+nodnssec", "+coflag"]);
        assert!(!conf.dnssec_ok());
        assert!(conf.compact_answers_ok());
        assert_eq!(conf.edns(), edns(0));

        // +dnssec keeps the version of an EDNS that is on
        let conf = config(&["+edns=1", "+dnssec"]);
        assert!(conf.dnssec_ok());
        assert_eq!(conf.edns(), edns(1));

        // +coflag without EDNS leaves the flag clear and EDNS off
        let conf = config(&["+noedns", "+coflag"]);
        assert!(!conf.compact_answers_ok());
        assert_eq!(conf.edns(), EDns::Off);
    }

    // Reads the EDNS options of the query of a command line that names a
    // nameserver.
    fn options(opts: &[&str]) -> Vec<(EdnsOptionCode, Vec<u8>)> {
        config(opts)
            .edns_options()
            .map(|o| (o.code, o.data.to_vec()))
            .collect()
    }

    // Exercises the NSID option of the query, which ch4 sends as dig does: on
    // request only, empty, with +nsid enabling EDNS as it is read, and not
    // at all when a later +noedns turns EDNS off. Simulates command lines
    // with and without the option, and with +noedns before and after it.
    #[test]
    fn nsid_follows_dig() {
        let nsid = vec![(EdnsOptionCode::NSID, vec![])];

        // by default no option is sent
        assert_eq!(options(&[]), []);

        // +nsid sends the empty option, and the last option wins
        assert_eq!(options(&["+nsid"]), nsid);
        assert_eq!(options(&["+nsid", "+nonsid"]), []);

        // +nsid enables EDNS as it is read
        let conf = config(&["+noedns", "+nsid"]);
        assert!(matches!(conf.edns(), EDns::On { version: 0, .. }));
        assert_eq!(options(&["+noedns", "+nsid"]), nsid);

        // a later +noedns turns EDNS off, and the option with it
        let conf = config(&["+nsid", "+noedns"]);
        assert_eq!(conf.edns(), EDns::Off);
        assert_eq!(options(&["+nsid", "+noedns"]), []);
    }

    // Exercises the edns-client-subnet option of the query, which ch4 sends as
    // dig does: on request only, with the address cut to the source prefix,
    // the full length of the address by default, a short IPv4 address with a
    // prefix length filled with zeros, 0 for 0.0.0.0/0, and with +subnet
    // enabling EDNS and keeping it on after a later +noedns. Simulates command
    // lines with an IPv4 /24, a whole IPv6 address, short IPv4 addresses, the
    // 0 of a client that keeps its address private, +nosubnet, +noedns before
    // and after the option, and values that are not a subnet.
    #[test]
    fn subnet_follows_dig() {
        let ecs = |data: &[u8]| vec![(EdnsOptionCode::EDNS_CLIENT_SUBNET, data.to_vec())];

        // the family, the source prefix length, a scope of 0 and the address
        // cut to the prefix
        let expected = ecs(b"\x00\x01\x18\x00\xc0\x00\x02");
        assert_eq!(options(&["+subnet=192.0.2.1/24"]), expected);

        // an address without a prefix length is sent whole
        let mut data = b"\x00\x02\x80\x00".to_vec();
        data.extend_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        assert_eq!(options(&["+subnet=2001:db8::1"]), ecs(&data));

        // a short IPv4 address with a prefix length ends in zeros
        assert_eq!(options(&["+subnet=192.0.2/24"]), expected);
        let expected = ecs(b"\x00\x01\x08\x00\x0a");
        assert_eq!(options(&["+subnet=10/8"]), expected);

        // 0 is the IPv4 family with a source prefix length of 0, as is 0/0
        for value in ["+subnet=0", "+subnet=0/0"] {
            assert_eq!(options(&[value]), ecs(b"\x00\x01\x00\x00"), "{value}");
        }

        // +nosubnet sends no option
        assert_eq!(options(&["+subnet=0", "+nosubnet"]), []);

        // the option keeps EDNS on whatever the order of +noedns
        for opts in [["+noedns", "+subnet=0"], ["+subnet=0", "+noedns"]] {
            assert!(matches!(config(&opts).edns(), EDns::On { .. }));
            assert_eq!(options(&opts), ecs(b"\x00\x01\x00\x00"));
        }

        // a prefix longer than the address, an address that is not one, and a
        // prefix length that is missing or not a number are bad options
        for value in [
            "192.0.2.1/33",
            "2001:db8::/129",
            "192.0.2",
            "192.0.2.1/",
            "192.0.2.1/x",
        ] {
            assert_eq!(subnet_data(value), None, "{value}");
        }
    }

    // Exercises the EXPIRE option of the query, which ch4 sends as dig does:
    // on request only, empty, and only with EDNS, which +expire leaves as it
    // is. Simulates command lines with and without the option, with
    // +noexpire, and with +noedns.
    #[test]
    fn expire_follows_dig() {
        let expire = vec![(EdnsOptionCode::EDNS_EXPIRE, vec![])];

        // +expire sends the empty option, and the last option wins
        assert_eq!(options(&["+expire"]), expire);
        assert_eq!(options(&["+expire", "+noexpire"]), []);

        // +expire leaves EDNS off, and sends no option without it
        let conf = config(&["+noedns", "+expire"]);
        assert_eq!(conf.edns(), EDns::Off);
        assert_eq!(options(&["+noedns", "+expire"]), []);
    }

    // Exercises the edns-tcp-keepalive option of the query, which ch4 sends
    // on request only, empty, and only with EDNS, which +keepalive leaves as
    // it is. Simulates command lines with and without the option over TCP,
    // with +nokeepalive, and with +noedns.
    #[test]
    fn keepalive_follows_dig() {
        let keepalive = vec![(EdnsOptionCode::EDNS_TCP_KEEPALIVE, vec![])];

        // +keepalive sends the empty option, and the last option wins
        assert_eq!(options(&["+tcp", "+keepalive"]), keepalive);
        assert_eq!(options(&["+tcp", "+keepalive", "+nokeepalive"]), []);

        // +keepalive leaves EDNS off, and sends no option without it
        let conf = config(&["+tcp", "+noedns", "+keepalive"]);
        assert_eq!(conf.edns(), EDns::Off);
        assert_eq!(options(&["+tcp", "+noedns", "+keepalive"]), []);
    }

    // Exercises DNS cookies, which ch4 sends as dig does: by default and on
    // request, with +cookie enabling EDNS as it is read, and not at all when
    // +noedns turns EDNS off. Exercises also whether rsdns checked the
    // cookies of the printed responses, which it did not for the responses
    // of --read. Simulates command lines with and without the options, with
    // +noedns before and after +cookie, and with --read.
    #[test]
    fn cookies_follow_dig() {
        // by default cookies are sent
        assert!(config(&[]).dns_cookies());

        // +nocookie sends none, and the last option wins
        assert!(!config(&["+nocookie"]).dns_cookies());
        assert!(config(&["+nocookie", "+cookie"]).dns_cookies());

        // +noedns turns EDNS off, and cookies with it
        assert!(!config(&["+noedns"]).dns_cookies());

        // +cookie enables EDNS as it is read
        let conf = config(&["+nocookie", "+noedns", "+cookie"]);
        assert!(conf.dns_cookies());
        assert!(matches!(conf.edns(), EDns::On { version: 0, .. }));

        // a later +noedns turns EDNS off, and cookies with it
        let conf = config(&["+cookie", "+noedns"]);
        assert!(!conf.dns_cookies());
        assert_eq!(conf.edns(), EDns::Off);

        // rsdns checks the cookies of a query, but not of a response that
        // --read reads from a file
        for (read, checked) in [(&[][..], true), (&["--read", "responses.json"], false)] {
            let argv = ["ch4", "@127.0.0.1", "+cookie"].iter().chain(read);
            let mut args = Args::try_parse_from(argv).expect("failed to parse the arguments");
            args.parse_args().expect("failed to read the options");
            assert_eq!(args.cookies_checked(), checked, "{read:?}");
        }
    }

    // Exercises the options of +ednsopt, which ch4 sends as dig does: the
    // code with the data in hex, in the order of the command line, every one
    // that +noednsopt does not clear, and only with EDNS, which +ednsopt
    // leaves as it is. Simulates command lines with an empty option, an
    // option with data in both cases, two options, +noednsopt between
    // options, +noedns, and values that are not an option.
    #[test]
    fn ednsopt_follows_dig() {
        let option = |code: u16, data: &[u8]| (EdnsOptionCode::from(code), data.to_vec());

        // the code alone sends an empty option
        assert_eq!(options(&["+ednsopt=3"]), [option(3, b"")]);

        // the data is read in hex of either case
        let expected = [option(65001, b"\xde\xad")];
        assert_eq!(options(&["+ednsopt=65001:DEad"]), expected);

        // the options are sent in the order of the command line
        let expected = [option(3, b""), option(65001, b"\x01")];
        assert_eq!(options(&["+ednsopt=3", "+ednsopt=65001:01"]), expected);

        // +noednsopt clears the options before it
        let opts = ["+ednsopt=3", "+noednsopt", "+ednsopt=19"];
        assert_eq!(options(&opts), [option(19, b"")]);

        // +ednsopt leaves EDNS off, and sends no option without it
        let conf = config(&["+noedns", "+ednsopt=3"]);
        assert_eq!(conf.edns(), EDns::Off);
        assert_eq!(options(&["+noedns", "+ednsopt=3"]), []);

        // a code that is not a number or above 65535, and data that is not
        // whole octets of hex digits are bad options
        for value in ["", "nsid", "65536", "3:f", "3:zz", "3:+f", "3:\u{e9}"] {
            assert_eq!(ednsopt(value), None, "{value}");
        }
    }

    // Exercises the command line that the header of a response shows: the
    // files of --save and --read, then the arguments. Simulates each file
    // alone, both together, and neither.
    #[test]
    fn cmd_line_shows_the_files() {
        let cmd_line = |argv: &[&str]| {
            let argv = ["ch4"].iter().chain(argv);
            Args::try_parse_from(argv)
                .expect("failed to parse the arguments")
                .cmd_line()
        };

        // each file alone
        assert_eq!(cmd_line(&["-s", "a.json", "x"]), "--save a.json x");
        assert_eq!(cmd_line(&["-r", "a.json", "x"]), "--read a.json x");

        // both files, whatever their order on the command line
        let both = "--save b.json --read a.json x";
        assert_eq!(cmd_line(&["-r", "a.json", "-s", "b.json", "x"]), both);
        assert_eq!(cmd_line(&["-s", "b.json", "x", "-r", "a.json"]), both);

        // the arguments alone
        assert_eq!(cmd_line(&["@127.0.0.1", "x"]), "@127.0.0.1 x");
    }
}
