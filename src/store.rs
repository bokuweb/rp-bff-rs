//! Placeholder, replaced by the store commit.
pub trait SessionStore: Send + Sync {}

#[derive(Default)]
pub struct MemoryStore;

impl MemoryStore {
    pub fn new() -> Self {
        Self
    }
}

impl SessionStore for MemoryStore {}
