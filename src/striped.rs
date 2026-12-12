//! Striped cache-line-padded concurrency primitives for read-heavy shared state.

use std::sync::{
    Arc, RwLock, RwLockReadGuard,
    atomic::{AtomicUsize, Ordering},
};

pub(crate) const STRIPES: usize = 16;

static NEXT_SLOT: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static SLOT: usize = NEXT_SLOT.fetch_add(1, Ordering::Relaxed) & (STRIPES - 1);
}

#[inline]
pub(crate) fn thread_slot() -> usize {
    SLOT.with(|slot| *slot)
}

#[repr(align(128))]
pub(crate) struct Aligned<T>(pub(crate) T);

pub(crate) struct StripedArc<T> {
    stripes: [Aligned<RwLock<Arc<T>>>; STRIPES],
}

impl<T> StripedArc<T> {
    pub(crate) fn new(value: Arc<T>) -> Self {
        Self {
            stripes: std::array::from_fn(|_| Aligned(RwLock::new(Arc::clone(&value)))),
        }
    }

    #[inline]
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, Arc<T>> {
        self.stripes[thread_slot()]
            .0
            .read()
            .expect("striped lock poisoned")
    }

    #[inline]
    pub(crate) fn snapshot(&self) -> Arc<T> {
        Arc::clone(&self.read())
    }

    pub(crate) fn replace(&self, next: Arc<T>) -> Arc<T> {
        let mut guards = Vec::with_capacity(STRIPES);
        for stripe in &self.stripes {
            guards.push(stripe.0.write().expect("striped lock poisoned"));
        }
        let previous = Arc::clone(&guards[0]);
        for guard in &mut guards {
            **guard = Arc::clone(&next);
        }
        previous
    }

    pub(crate) fn update_with<E>(
        &self,
        build: impl FnOnce(&Arc<T>) -> Result<Arc<T>, E>,
    ) -> Result<Arc<T>, E> {
        let mut guards = Vec::with_capacity(STRIPES);
        for stripe in &self.stripes {
            guards.push(stripe.0.write().expect("striped lock poisoned"));
        }
        let next = build(&guards[0])?;
        let previous = Arc::clone(&guards[0]);
        for guard in &mut guards {
            **guard = Arc::clone(&next);
        }
        Ok(previous)
    }
}
