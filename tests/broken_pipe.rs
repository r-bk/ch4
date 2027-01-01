use std::{
    fs,
    io::pipe,
    net::UdpSocket,
    path::PathBuf,
    process::{Command, Output},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

// Two responses to example.com. A IN with the answer 192.0.2.1, as --save
// writes them.
const SAVED: &str = r#"[
  {"data": "EjSBgAABAAEAAAAAB2V4YW1wbGUDY29tAAABAAHADAABAAEAAAEsAATAAAIB"},
  {"data": "EjSBgAABAAEAAAAAB2V4YW1wbGUDY29tAAABAAHADAABAAEAAAEsAATAAAIB"}
]"#;

// Returns a path for a file of the test under the temporary directory of the
// tests.
fn temp_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name)
}

// Runs ch4 with its output going to a pipe whose reader is gone, so that
// every write to the output fails.
fn run_with_closed_output(args: &[&str]) -> Output {
    // close the read end before ch4 starts
    let (reader, writer) = pipe().expect("failed to create a pipe");
    drop(reader);
    Command::new(env!("CARGO_BIN_EXE_ch4"))
        .args(args)
        .stdout(writer)
        .output()
        .expect("failed to run ch4")
}

// Starts a server on a free local UDP port that answers every query with the
// header and the question of the query, the QR bit set and no records.
// Returns the port and the count of the queries that it answered.
fn serve() -> (u16, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("failed to bind the server");
    let port = sock.local_addr().unwrap().port();
    let answered = Arc::new(AtomicUsize::new(0));
    let count = answered.clone();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((len, peer)) = sock.recv_from(&mut buf) {
            // find the end of the question: the labels of the name, its
            // final zero and the type and class
            let mut end = 12;
            while end < len && buf[end] != 0 {
                end += 1 + buf[end] as usize;
            }
            end += 5;

            // reply with the header and the question, as a response with no
            // records, and count the query before the reply can end ch4
            let mut reply = buf[..end].to_vec();
            reply[2] |= 0x80;
            reply[6..12].fill(0);
            count.fetch_add(1, Ordering::SeqCst);
            let _ = sock.send_to(&reply, peer);
        }
    });
    (port, answered)
}

// Checks that ch4 goes on with its queries and writes the file of --save when
// the reader of its output is gone. Simulates `ch4 ... | head -1` on two
// names, asked of a local server.
#[test]
fn test_queries_to_closed_output() {
    // a server to answer the queries, and the file to save the responses to
    let (port, answered) = serve();
    let port = port.to_string();
    let saved = temp_path("closed-output-saved.json");
    let _ = fs::remove_file(&saved);

    // ask for the two names with the output closed
    let output = run_with_closed_output(&[
        "@127.0.0.1",
        "-p",
        &port,
        "+nocookie",
        "--save",
        saved.to_str().unwrap(),
        "a.example.",
        "b.example.",
    ]);

    // ch4 succeeds with nothing on stderr, after it sent both queries and
    // saved both responses
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
    assert_eq!(answered.load(Ordering::SeqCst), 2);
    let saved = fs::read_to_string(&saved).expect("failed to read the saved file");
    assert_eq!(saved.matches("\"data\"").count(), 2);
}

// Checks that ch4 prints every response and exits quietly with status 0 when
// the reader of its output is gone. Simulates `ch4 ... | head -1` on two
// responses, read from a file so that no query goes to the network.
#[test]
fn test_responses_to_closed_output() {
    for (name, format) in [
        ("zone", None),
        ("short", Some("+short")),
        ("rust", Some("+rust")),
    ] {
        // the two responses to print
        let input = temp_path(&format!("closed-output-{name}.json"));
        fs::write(&input, SAVED).expect("failed to write the input");

        // print them to the closed output, with a nameserver given, so that
        // ch4 does not look for the nameservers of the host
        let mut args = vec!["@127.0.0.1", "--read", input.to_str().unwrap()];
        args.extend(format);
        let output = run_with_closed_output(&args);

        // ch4 succeeds with nothing on stderr
        assert!(output.status.success(), "{name}: {:?}", output.status);
        assert_eq!(String::from_utf8_lossy(&output.stderr), "", "{name}");
    }
}

// Checks that ch4 exits quietly with status 0 when the reader of the output
// of --info is gone. Simulates `ch4 --info | head -1`.
#[test]
fn test_info_to_closed_output() {
    // print the build information to the closed output
    let output = run_with_closed_output(&["--info"]);

    // ch4 succeeds with nothing on stderr
    assert!(output.status.success(), "{:?}", output.status);
    assert_eq!(String::from_utf8_lossy(&output.stderr), "");
}
