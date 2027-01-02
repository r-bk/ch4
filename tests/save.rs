use std::{fs, process::Command};

// Two responses to example.com. A IN, with the answers 192.0.2.1 and
// 192.0.2.2, from two nameservers at two times, as --save writes them.
const SAVED: &str = r#"[
  {
    "data": "EjSBgAABAAEAAAAAB2V4YW1wbGUDY29tAAABAAHADAABAAEAAAEsAATAAAIB",
    "qname": "example.com",
    "qtype": "A",
    "nameserver": "192.0.2.53:53",
    "timestamp": {"secs": 1766181600, "nanos": 123456700},
    "duration": {"secs": 0, "nanos": 5000000}
  },
  {
    "data": "EjSBgAABAAEAAAAAB2V4YW1wbGUDY29tAAABAAHADAABAAEAAAEsAATAAAIC",
    "qname": "example.com",
    "qtype": "A",
    "nameserver": "[2001:db8::53]:5353",
    "timestamp": {"secs": 1766181601, "nanos": 0},
    "duration": {"secs": 1, "nanos": 100}
  }
]"#;

// Three responses to example.com: to MX IN with the answer 10
// mail.example.com. and to AAAA IN with the answer 2001:db8::1, as --save
// writes them, and to TXT IN with the answer "hello", saved without its type.
const SAVED_TYPES: &str = r#"[
  {
    "data": "EjSBgAABAAEAAAAAB2V4YW1wbGUDY29tAAAPAAHADAAPAAEAAAEsAAkACgRtYWlswAw=",
    "qname": "example.com",
    "qtype": "MX"
  },
  {
    "data": "EjSBgAABAAEAAAAAB2V4YW1wbGUDY29tAAAcAAHADAAcAAEAAAEsABAgAQ24AAAAAAAAAAAAAAAB",
    "qname": "example.com",
    "qtype": "AAAA"
  },
  {
    "data": "EjSBgAABAAEAAAAAB2V4YW1wbGUDY29tAAAQAAHADAAQAAEAAAEsAAYFaGVsbG8=",
    "qname": "example.com"
  }
]"#;

// Parses the JSON of a file that --save wrote.
fn parse(json: &str) -> serde_json::Value {
    serde_json::from_str(json).expect("the file is not JSON")
}

// Checks that --read with --save writes the responses that it reads, in their
// order, each with its query, nameserver, time and duration. Simulates saving
// the responses of an earlier --save again.
#[test]
fn test_read_and_save() {
    // the two responses to read, and the file to save them to
    let dir = env!("CARGO_TARGET_TMPDIR");
    let input = format!("{dir}/read-and-save-in.json");
    let saved = format!("{dir}/read-and-save-out.json");
    fs::write(&input, SAVED).expect("failed to write the input");
    let _ = fs::remove_file(&saved);

    // read and save them, with a nameserver given, so that ch4 does not look
    // for the nameservers of the host
    let output = Command::new(env!("CARGO_BIN_EXE_ch4"))
        .args(["@127.0.0.1", "--read", &input, "--save", &saved])
        .output()
        .expect("failed to run ch4");

    // ch4 succeeds and saves the two responses as they were
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    let saved = fs::read_to_string(&saved).expect("failed to read the saved file");
    assert_eq!(parse(&saved), parse(SAVED));
}

// Checks that --read with +short prints the records of the type that each
// response was saved with, and of the type on the command line for a response
// saved without its type. Simulates reading the responses of queries of
// other types than the default A.
#[test]
fn test_read_short() {
    // the three responses to read
    let dir = env!("CARGO_TARGET_TMPDIR");
    let input = format!("{dir}/read-short-in.json");
    fs::write(&input, SAVED_TYPES).expect("failed to write the input");

    // read them with +short and the type TXT on the command line, with a
    // nameserver given, so that ch4 does not look for the nameservers of the
    // host
    let output = Command::new(env!("CARGO_BIN_EXE_ch4"))
        .args(["@127.0.0.1", "--read", &input, "+short", "TXT"])
        .output()
        .expect("failed to run ch4");

    // ch4 succeeds and prints the MX record and the AAAA record by their
    // saved types, then the TXT record by the type on the command line
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "10 mail.example.com.\n2001:db8::1\n\"hello\"\n"
    );
}
