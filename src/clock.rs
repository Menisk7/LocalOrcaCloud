use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Source of the current time as Unix milliseconds.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub fn system() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    })
}

/// Test clock reading from a shared atomic.
pub fn fixed(t: Arc<AtomicI64>) -> Clock {
    Arc::new(move || t.load(Ordering::SeqCst))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_follows_atomic() {
        let t = Arc::new(AtomicI64::new(5));
        let c = fixed(t.clone());
        assert_eq!(c(), 5);
        t.store(9, Ordering::SeqCst);
        assert_eq!(c(), 9);
    }

    #[test]
    fn system_is_plausible() {
        assert!(system()() > 1_700_000_000_000);
    }
}
