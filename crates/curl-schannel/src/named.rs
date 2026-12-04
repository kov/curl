//! Which client certificate the options name: the blob before the file
//! or store, as schannel.c's `schannel_acquire_credential_handle` reads
//! them. Nothing of Windows is in it, so it is tested everywhere.

/// Where the client certificate comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Named<'a> {
    /// `CURLOPT_SSLCERT_BLOB`'s PKCS #12 bytes.
    Blob(&'a [u8]),
    /// `CURLOPT_SSLCERT`'s store location or file name.
    Name(&'a [u8]),
}

/// The certificate named by `blob` or `name`, the blob first and the name
/// read only without one; none if neither is set.
pub(crate) fn named<'a>(blob: Option<&'a [u8]>, name: Option<&'a [u8]>) -> Option<Named<'a>> {
    match (blob, name) {
        (Some(b), _) => Some(Named::Blob(b)),
        (None, Some(n)) => Some(Named::Name(n)),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With both set, the blob is the identity presented, as in C: the
    /// file or store is not read.
    #[test]
    fn the_blob_is_named_before_the_file() {
        assert_eq!(
            named(Some(b"blob"), Some(b"cert.p12")),
            Some(Named::Blob(b"blob"))
        );
        assert_eq!(
            named(None, Some(b"cert.p12")),
            Some(Named::Name(b"cert.p12"))
        );
        assert_eq!(named(Some(b"blob"), None), Some(Named::Blob(b"blob")));
        assert_eq!(named(None, None), None);
    }
}
