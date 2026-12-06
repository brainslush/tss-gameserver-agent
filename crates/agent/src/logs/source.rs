//! A host file as a [`ByteSource`], and the host's time zone as log queries need it.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_core::logs::ByteSource;
use agent_core::time::LocalSecs;
use agent_host::HostBackend;

/// A file opened with `HostBackend::open_shared`, read at offsets. Every read seeks first,
/// so the file may grow between reads.
pub struct HostSource<F>(F);

impl<F: Read + Seek> HostSource<F> {
    #[must_use]
    pub fn new(file: F) -> Self {
        Self(file)
    }
}

impl<F: Read + Seek> ByteSource for HostSource<F> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.0.seek(SeekFrom::Start(offset))?;
        self.0.read(buf)
    }

    fn len(&mut self) -> io::Result<u64> {
        self.0.seek(SeekFrom::End(0))
    }
}

/// The host's UTC offset (local minus UTC, in seconds) at a local time, as
/// [`Zone`](agent_core::logs::Zone) takes it.
pub(crate) type ZoneFn = dyn Fn(LocalSecs) -> i32 + Send + Sync;

/// Local hours remembered before the cache starts over (about eleven years of hours).
const ZONE_CACHE_HOURS: usize = 100_000;

/// The host's zone, asking `utc_offset` once per hour of local time. The lookup is made at
/// the start of the hour: offsets change on the hour. A failing lookup counts as UTC.
pub(crate) fn host_zone<H: HostBackend + 'static>(host: Arc<H>) -> Arc<ZoneFn> {
    let cache: Mutex<HashMap<i64, i32>> = Mutex::new(HashMap::new());
    Arc::new(move |at: LocalSecs| {
        let hour = at.0.div_euclid(3600);
        if let Some(&offset) = cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&hour)
        {
            return offset;
        }
        let local = hour.saturating_mul(3600);
        // The offset at the local time read as UTC is a first guess; the offset at the UTC
        // instant it gives is the answer (the same unless a change lies in between).
        let guess = offset_at(&*host, local);
        let offset = offset_at(&*host, local.saturating_sub(i64::from(guess)));
        let mut cache = cache.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= ZONE_CACHE_HOURS {
            cache.clear();
        }
        cache.insert(hour, offset);
        offset
    })
}

/// The host's offset at the UTC second `secs`.
fn offset_at<H: HostBackend>(host: &H, secs: i64) -> i32 {
    host.utc_offset(at_secs(secs)).unwrap_or_else(|e| {
        tracing::warn!(error = %e, "cannot read the host's UTC offset; assuming UTC");
        0
    })
}

/// The instant `secs` seconds after the epoch (before it when negative).
pub(crate) fn at_secs(secs: i64) -> SystemTime {
    let d = Duration::from_secs(secs.unsigned_abs());
    if secs >= 0 {
        UNIX_EPOCH + d
    } else {
        UNIX_EPOCH - d
    }
}

/// Seconds since the epoch of `t` (negative before it).
pub(crate) fn secs_of(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => i64::try_from(e.duration().as_secs()).map_or(i64::MIN, |s| -s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_source_reads_at_offsets_and_sees_growth() {
        let mut src = HostSource::new(io::Cursor::new(b"hello world".to_vec()));
        let mut buf = [0; 5];
        assert_eq!(src.read_at(6, &mut buf).unwrap(), 5);
        assert_eq!(&buf, b"world");
        assert_eq!(src.len().unwrap(), 11);
        assert_eq!(src.read_at(11, &mut buf).unwrap(), 0);
    }

    #[test]
    fn epoch_seconds_round_trip() {
        for s in [-90_000, -1, 0, 1, 1_800_000_000] {
            assert_eq!(secs_of(at_secs(s)), s);
        }
    }
}
