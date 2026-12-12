//! One active aggregate and at most one request-held retired generation.
use crate::policy::Policy;
use crate::striped::StripedArc;
use anyhow::{Result, ensure};
use std::sync::{Arc, Mutex, Weak};

pub struct Generation {
    pub number: u64,
    pub policy: Policy,
}

pub struct PolicyHandle {
    current: StripedArc<Generation>,
    retired: Mutex<Weak<Generation>>,
}

impl PolicyHandle {
    pub fn new(policy: Policy) -> Arc<Self> {
        Arc::new(Self {
            current: StripedArc::new(Arc::new(Generation { number: 1, policy })),
            retired: Mutex::new(Weak::new()),
        })
    }

    #[inline]
    pub fn snapshot(&self) -> Arc<Generation> {
        self.current.snapshot()
    }

    #[inline]
    pub(crate) fn with_policy<R>(&self, f: impl FnOnce(&Policy) -> R) -> R {
        f(&self.current.read().policy)
    }

    pub(crate) fn ensure_available(&self) -> Result<()> {
        let _current = self.current.read();
        let retired = self.retired.lock().expect("filter generation retired");
        ensure!(
            retired.strong_count() == 0,
            "subscription_busy: old requests still use a retired generation"
        );
        Ok(())
    }

    pub(crate) fn retained_bytes_with_locals(&self, locals: &[&Policy]) -> usize {
        let current = self.current.read();
        let retired = self
            .retired
            .lock()
            .expect("filter generation retired")
            .upgrade();
        let mut policies = vec![&current.policy];
        for policy in retired
            .as_ref()
            .map(|generation| &generation.policy)
            .into_iter()
            .chain(locals.iter().copied())
        {
            if !policies
                .iter()
                .any(|existing| existing.same_allocation(policy))
            {
                policies.push(policy);
            }
        }
        policies.into_iter().fold(0_usize, |bytes, policy| {
            bytes.saturating_add(policy.owned_bytes())
        })
    }

    pub(crate) fn publish(&self, policy: Policy) {
        self.try_publish(policy)
            .expect("single filter publication owner");
    }

    pub(crate) fn try_publish(&self, policy: Policy) -> Result<()> {
        self.try_publish_with(policy, || Ok(()))
    }

    pub(crate) fn try_publish_with(
        &self,
        policy: Policy,
        before_publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.current.update_with(|current| {
            let mut retired = self.retired.lock().expect("filter generation retired");
            ensure!(
                retired.strong_count() == 0,
                "subscription_busy: old requests still use a retired generation"
            );
            before_publish()?;
            let number = current.number.saturating_add(1);
            *retired = Arc::downgrade(current);
            Ok(Arc::new(Generation { number, policy }))
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn memory_counts_shared_local_once_and_distinct_old_local_until_release() {
        let local: Policy = toml::from_str("enabled=true\nblock_exact=['one.test']").unwrap();
        let handle = PolicyHandle::new(local.clone());
        assert_eq!(
            handle.retained_bytes_with_locals(&[&local]),
            local.owned_bytes()
        );
        let request = handle.snapshot();
        let next: Policy = toml::from_str("enabled=true\nblock_exact=['two.test']").unwrap();
        handle.publish(next.clone());
        let total = local.owned_bytes() + next.owned_bytes();
        assert_eq!(handle.retained_bytes_with_locals(&[&local, &next]), total);
        drop(request);
        assert_eq!(handle.retained_bytes_with_locals(&[]), next.owned_bytes());
        assert_eq!(handle.retained_bytes_with_locals(&[&local, &next]), total);
    }

    #[test]
    fn requests_pin_only_one_retired_generation() {
        let handle = PolicyHandle::new(Policy::default());
        let request = handle.snapshot();
        handle.publish(Policy::default());
        assert_eq!(request.number, 1);
        assert_eq!(handle.snapshot().number, 2);
        assert!(handle.ensure_available().is_err());
        drop(request);
        handle.ensure_available().unwrap();
        handle.publish(Policy::default());
        assert_eq!(handle.snapshot().number, 3);
    }
}
