use std::io::{self, ErrorKind, StdoutLock, Write};

pub struct Out<W> {
    inner: W,
    closed: bool,
}

pub fn stdout() -> Out<StdoutLock<'static>> {
    Out::new(io::stdout().lock())
}

impl<W: Write> Out<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            closed: false,
        }
    }
}

impl<W: Write> Write for Out<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.closed {
            match self.inner.write(buf) {
                Err(e) if e.kind() == ErrorKind::BrokenPipe => self.closed = true,
                res => return res,
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.closed {
            match self.inner.flush() {
                Err(e) if e.kind() == ErrorKind::BrokenPipe => self.closed = true,
                res => return res,
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A writer that keeps what it is given until it is told to fail, and
    // then fails every write and flush with the error of that kind.
    #[derive(Default)]
    struct Pipe {
        data: Vec<u8>,
        fail: Option<ErrorKind>,
        calls: usize,
    }

    impl Write for Pipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            match self.fail {
                Some(kind) => Err(kind.into()),
                None => {
                    self.data.extend_from_slice(buf);
                    Ok(buf.len())
                }
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            self.calls += 1;
            match self.fail {
                Some(kind) => Err(kind.into()),
                None => Ok(()),
            }
        }
    }

    // Checks that the output passes what is written to a working writer.
    // Simulates a reader that reads all the output.
    #[test]
    fn test_write() {
        let mut out = Out::new(Pipe::default());

        // the text reaches the writer as it is
        writeln!(out, "first").unwrap();
        write!(out, "second").unwrap();
        out.flush().unwrap();
        assert_eq!(out.inner.data, b"first\nsecond");
    }

    // Checks that the output drops all it is given from the first broken
    // pipe on, and reports no error. Simulates a reader that exits after a
    // part of the output, as `head -1` does.
    #[test]
    fn test_broken_pipe() {
        let mut out = Out::new(Pipe::default());

        // the first line reaches the reader
        writeln!(out, "first").unwrap();

        // the reader exits: the write that finds the pipe broken succeeds
        out.inner.fail = Some(ErrorKind::BrokenPipe);
        writeln!(out, "second").unwrap();
        assert_eq!(out.inner.calls, 2);

        // later writes and flushes succeed and no longer reach the writer
        writeln!(out, "third").unwrap();
        out.flush().unwrap();
        assert_eq!(out.inner.calls, 2);
        assert_eq!(out.inner.data, b"first\n");
    }

    // Checks that a broken pipe found by a flush closes the output too.
    // Simulates a reader that exits while the output is buffered.
    #[test]
    fn test_broken_pipe_in_flush() {
        let mut out = Out::new(Pipe::default());

        // the flush finds the pipe broken and succeeds
        out.inner.fail = Some(ErrorKind::BrokenPipe);
        out.flush().unwrap();

        // later writes no longer reach the writer
        writeln!(out, "first").unwrap();
        assert_eq!(out.inner.calls, 1);
    }

    // Checks that an error other than a broken pipe reaches the caller, and
    // that the output keeps writing after it. Simulates a full disk under a
    // file that the output is redirected to.
    #[test]
    fn test_other_error() {
        let mut out = Out::new(Pipe::default());

        // the write fails with the error of the writer
        out.inner.fail = Some(ErrorKind::StorageFull);
        let err = writeln!(out, "first").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);
        let err = out.flush().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::StorageFull);

        // the output is not closed: a write reaches the writer again
        out.inner.fail = None;
        writeln!(out, "second").unwrap();
        assert_eq!(out.inner.data, b"second\n");
    }
}
