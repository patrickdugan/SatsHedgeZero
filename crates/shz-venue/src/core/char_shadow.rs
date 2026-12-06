//! One-way shadow export. Errors are visible in /api/status; default matching is unchanged.
use super::*;
use shz_dex::routing::char_shadow::ShadowMirror;

pub struct Observer {
    mirror: ShadowMirror,
    next_us: u64,
    error: Option<String>,
    checkpoints: u64,
}
impl Venue {
    pub fn char_shadow_enable(&mut self, state: &Path, directory: &Path) -> Result<(), String> {
        if self.char_shadow.is_some() {
            return Err("shadow observer already enabled".into());
        }
        let mut mirror = ShadowMirror::open(state.join("router.wal"), directory)?;
        mirror.checkpoint(
            &self
                .router
                .char_shadow_checkpoint()
                .map_err(|e| e.to_string())?,
        )?;
        self.char_shadow = Some(Observer {
            mirror,
            next_us: 0,
            error: None,
            checkpoints: 1,
        });
        Ok(())
    }
    pub(super) fn char_shadow_tick(&mut self, now: u64) {
        let Some(observer) = self.char_shadow.as_mut() else {
            return;
        };
        if now < observer.next_us || observer.error.is_some() {
            return;
        }
        observer.next_us = now.saturating_add(1_000_000);
        match self
            .router
            .char_shadow_checkpoint()
            .map_err(|e| e.to_string())
            .and_then(|c| observer.mirror.checkpoint(&c))
        {
            Ok(true) => observer.checkpoints += 1,
            Ok(false) => (),
            Err(error) => observer.error = Some(error),
        }
    }
    pub(super) fn char_shadow_status(&self) -> Value {
        self.char_shadow.as_ref().map(|o|json!({"enabled":true,"mode":"shadow","certified_ordering":false,
            "records":o.mirror.tip().records,"digest":hex::encode(o.mirror.tip().digest),"checkpoints":o.checkpoints,"error":o.error}))
            .unwrap_or_else(||json!({"enabled":false}))
    }
}
