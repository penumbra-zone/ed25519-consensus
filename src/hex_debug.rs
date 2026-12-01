use core::fmt;

/// Formats a byte slice as a quoted lowercase hex string in `Debug` output,
/// without allocating.
pub(crate) struct HexDebug<'a>(pub(crate) &'a [u8]);

impl fmt::Debug for HexDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("\"")?;
        for byte in self.0 {
            write!(f, "{:02x}", byte)?;
        }
        f.write_str("\"")
    }
}
