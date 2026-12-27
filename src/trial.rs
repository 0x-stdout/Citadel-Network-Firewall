// Citadel - a simple firewall for Windows
// Copyright © 2026 Mukhtar. Licensed under the GNU General Public License, version 3 only.

//! The safe trial. The first time filters are switched on in a run, they are temporary (a restart
//! removes them) and they switch themselves off again unless the person confirms that the network
//! still works. The timer is a thread of its own, so it keeps running when the window is slow.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

/// How long the person has to answer.
pub const TRIAL_SECS: u64 = 60;

/// One trial at a time. Kept apart from the global one below so that it can be tested.
#[derive(Default)]
pub struct Timer {
    /// The trial that is running (0 = none). Each trial gets a new number, so an old timer
    /// that wakes up late can't end a newer trial.
    active: AtomicU64,
    counter: AtomicU64,
    /// The timer ran out and acted.
    expired: AtomicBool,
}

impl Timer {
    /// Starts a trial. When `wait` has passed and nobody has called `end`, `on_expire` runs once.
    pub fn start(this: &Arc<Timer>, wait: Duration, on_expire: impl FnOnce() + Send + 'static) {
        let id = this.counter.fetch_add(1, Ordering::SeqCst) + 1;
        this.active.store(id, Ordering::SeqCst);
        this.expired.store(false, Ordering::SeqCst);
        let me = Arc::clone(this);
        std::thread::spawn(move || {
            std::thread::sleep(wait);
            if me.active.compare_exchange(id, 0, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
                // Reported first, so the window never takes a check that finds the filters gone
                // for something that removed them without the trial.
                me.expired.store(true, Ordering::SeqCst);
                on_expire();
            }
        });
    }

    /// Is a trial running?
    pub fn active(&self) -> bool {
        self.active.load(Ordering::SeqCst) != 0
    }

    /// The person answered (Keep or Turn off): the timer will not act. True if a trial was running.
    pub fn end(&self) -> bool {
        self.active.swap(0, Ordering::SeqCst) != 0
    }

    /// True once after the timer ran out and acted.
    pub fn take_expired(&self) -> bool {
        self.expired.swap(false, Ordering::SeqCst)
    }
}

static GLOBAL: LazyLock<Arc<Timer>> = LazyLock::new(|| Arc::new(Timer::default()));

/// Starts the trial: unless it is ended in time, Citadel's filters are removed.
pub fn begin() {
    Timer::start(&GLOBAL, Duration::from_secs(TRIAL_SECS), || {
        crate::activity::note("trial: no answer in time, the timer is removing the filters");
        let done = match crate::wfp::uninstall() {
            Ok(()) => "trial: the timer removed the filters".to_string(),
            Err(e) => format!("trial: the timer could not remove the filters: {e}"),
        };
        crate::activity::note(done);
    });
}

pub fn active() -> bool {
    GLOBAL.active()
}

pub fn end() -> bool {
    GLOBAL.end()
}

pub fn take_expired() -> bool {
    GLOBAL.take_expired()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flag() -> (Arc<AtomicBool>, impl FnOnce() + Send + 'static) {
        let hit = Arc::new(AtomicBool::new(false));
        let h = Arc::clone(&hit);
        (hit, move || h.store(true, Ordering::SeqCst))
    }

    #[test]
    fn nobody_answers_so_the_timer_acts() {
        let t = Arc::new(Timer::default());
        let (hit, act) = flag();
        Timer::start(&t, Duration::from_millis(50), act);
        assert!(t.active());
        std::thread::sleep(Duration::from_millis(500));
        assert!(hit.load(Ordering::SeqCst));
        assert!(!t.active());
        assert!(t.take_expired());
        assert!(!t.take_expired(), "reported only once");
    }

    #[test]
    fn an_answer_stops_the_timer() {
        let t = Arc::new(Timer::default());
        let (hit, act) = flag();
        Timer::start(&t, Duration::from_millis(100), act);
        assert!(t.end());
        std::thread::sleep(Duration::from_millis(500));
        assert!(!hit.load(Ordering::SeqCst), "the timer must not act after an answer");
        assert!(!t.take_expired());
        assert!(!t.end(), "nothing left to end");
    }

    #[test]
    fn an_old_timer_does_not_cut_a_new_trial_short() {
        let t = Arc::new(Timer::default());
        let (old_hit, old_act) = flag();
        Timer::start(&t, Duration::from_millis(100), old_act);
        t.end();
        let (new_hit, new_act) = flag();
        Timer::start(&t, Duration::from_millis(1500), new_act);
        std::thread::sleep(Duration::from_millis(400));
        assert!(!old_hit.load(Ordering::SeqCst));
        assert!(!new_hit.load(Ordering::SeqCst));
        assert!(t.active(), "the new trial is still running");
        t.end();
    }
}
