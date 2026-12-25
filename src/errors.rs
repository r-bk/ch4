#![cfg_attr(not(windows), allow(dead_code))]

tighterror::include_errors!(errors);

pub type Result<T> = std::result::Result<T, Error>;

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        match e.classify() {
            serde_json::error::Category::Io => {
                ErrorKind::from(e.io_error_kind().unwrap_or(std::io::ErrorKind::Other)).into()
            }
            serde_json::error::Category::Syntax => kind::JSON_SYNTAX.into(),
            serde_json::error::Category::Data => kind::JSON_DATA.into(),
            serde_json::error::Category::Eof => kind::JSON_EOF.into(),
        }
    }
}

impl From<std::fmt::Error> for Error {
    fn from(_: std::fmt::Error) -> Self {
        kind::FORMAT.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    // Checks that an error is as small as the u32 of its kind.
    #[test]
    fn test_size() {
        assert_eq!(std::mem::size_of::<Error>(), 4);
    }

    // Exercises the conversion of a serde_json error into the kind of its
    // category, as `--read` meets them in a saved file that is broken, holds
    // something else than saved responses, or is cut short.
    #[test]
    fn test_from_serde_json_error() {
        // A comma is missing between two numbers.
        let e = serde_json::from_str::<Vec<u32>>("[1 2]").unwrap_err();
        assert_eq!(Error::from(e).kind(), kind::JSON_SYNTAX);

        // A string stands where a number is expected.
        let e = serde_json::from_str::<Vec<u32>>("[\"a\"]").unwrap_err();
        assert_eq!(Error::from(e).kind(), kind::JSON_DATA);

        // The array is not closed.
        let e = serde_json::from_str::<Vec<u32>>("[1,").unwrap_err();
        assert_eq!(Error::from(e).kind(), kind::JSON_EOF);
    }

    // Exercises the conversion of a serde_json error that a failed read
    // causes, simulated by a reader that denies access.
    #[test]
    fn test_from_serde_json_io_error() {
        struct Denied;

        impl Read for Denied {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        }

        // The read fails before serde_json sees a byte.
        let e = serde_json::from_reader::<_, Vec<u32>>(Denied).unwrap_err();
        assert_eq!(Error::from(e).kind(), kind::PERMISSION_DENIED);
    }

    // Exercises the conversion of a formatting error, which a write to a
    // String never returns.
    #[test]
    fn test_from_fmt_error() {
        assert_eq!(Error::from(std::fmt::Error).kind(), kind::FORMAT);
    }
}
