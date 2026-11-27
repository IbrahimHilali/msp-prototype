//! Local safety supervisor between MRP commands and an actuated device.
//!
//! Rust port of `physical_protocols/safety.py` with the same rules (see
//! `docs/safety/hardware-safety-supervisor.md`):
//!
//! * Starts latched (`startup`); every trip commands `safe_stop` and stays
//!   latched until an operator [`SafetySupervisor::reset`] while every
//!   condition is healthy. Nothing re-arms on its own.
//! * [`SafetySupervisor::emergency_stop`] never takes the motion lock, so it
//!   never waits for an in-flight `apply`. A setpoint that raced a stop is
//!   followed by another `safe_stop`, so the stop always wins.
//! * Setpoints must name every axis, be finite, stay inside position limits
//!   and imply a speed at or below `max_velocity`. Rejected, never clamped.
//! * [`SafetySupervisor::check`] is the watchdog cycle: heartbeat, feedback
//!   freshness and validity, device fault, measured envelope, following
//!   error, and unconfirmed or unverified stops.
//! * Interlocks start open; opening one trips.
//!
//! Time comes from an injectable monotonic millisecond clock. This is
//! defence in depth in software, not a certified safety function, and never
//! replaces a hardwired emergency-stop circuit or a drive-level watchdog.
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Instant;

const MAX_REASON_BYTES: usize = 160;

/// Monotonic milliseconds since the first call in this process.
pub fn monotonic_ms() -> i64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as i64
}

/// A device driver could not perform an operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceError(pub String);
impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
}
impl std::error::Error for DeviceError {}

/// A motion request or reset was refused. The device was not moved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyRejected(pub String);
impl fmt::Display for SafetyRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.0) }
}
impl std::error::Error for SafetyRejected {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AxisState { pub position: f64, pub velocity: f64 }

#[derive(Debug, Clone, PartialEq)]
pub struct DeviceState {
    pub axes: BTreeMap<String, AxisState>,
    /// Device monotonic clock; must advance while feedback is healthy.
    pub timestamp_ms: i64,
    /// All axes at rest with motion power removed or held.
    pub stopped: bool,
    pub fault: Option<String>,
}

/// Driver contract, identical to the Python `ActuatorDevice`. `safe_stop`
/// must be idempotent and callable from any thread while `apply` runs.
pub trait ActuatorDevice: Send + Sync {
    fn axes(&self) -> Vec<String>;
    fn apply(&self, positions: &BTreeMap<String, f64>, duration_ms: i64) -> Result<(), DeviceError>;
    fn safe_stop(&self) -> Result<(), DeviceError>;
    /// Re-enable motion power after an operator reset. Must not move.
    fn release(&self) -> Result<(), DeviceError>;
    fn read_state(&self) -> Result<DeviceState, DeviceError>;
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AxisLimits {
    pub min_position: f64,
    pub max_position: f64,
    pub max_velocity: f64,
    pub max_following_error: f64,
}

impl AxisLimits {
    pub fn new(min_position: f64, max_position: f64, max_velocity: f64,
               max_following_error: f64) -> Result<Self, String> {
        let all = [min_position, max_position, max_velocity, max_following_error];
        if !all.iter().all(|v| v.is_finite()) { return Err("axis limits must be finite".into()); }
        if min_position >= max_position { return Err("min_position must be below max_position".into()); }
        if max_velocity <= 0.0 || max_following_error <= 0.0 {
            return Err("velocity and following-error limits must be positive".into());
        }
        Ok(Self { min_position, max_position, max_velocity, max_following_error })
    }
}

#[derive(Debug, Clone)]
pub struct SafetyConfig {
    pub limits: BTreeMap<String, AxisLimits>,
    pub interlocks: Vec<String>,
    pub heartbeat_timeout_ms: i64,
    pub feedback_timeout_ms: i64,
    pub stop_timeout_ms: i64,
    pub settle_ms: i64,
    pub min_duration_ms: i64,
    pub max_duration_ms: i64,
}

impl SafetyConfig {
    /// Same defaults as the Python `SafetyConfig`.
    pub fn new(limits: BTreeMap<String, AxisLimits>, interlocks: Vec<String>) -> Result<Self, String> {
        let config = Self { limits, interlocks, heartbeat_timeout_ms: 250, feedback_timeout_ms: 100,
                            stop_timeout_ms: 500, settle_ms: 200, min_duration_ms: 10,
                            max_duration_ms: 10_000 };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.limits.is_empty() || self.limits.keys().any(|k| k.is_empty()) {
            return Err("limits must name at least one axis".into());
        }
        let unique: BTreeSet<_> = self.interlocks.iter().collect();
        if unique.len() != self.interlocks.len() || self.interlocks.iter().any(|n| n.is_empty()) {
            return Err("interlock names must be unique and non-empty".into());
        }
        let timings = [self.heartbeat_timeout_ms, self.feedback_timeout_ms, self.stop_timeout_ms,
                       self.settle_ms, self.min_duration_ms, self.max_duration_ms];
        if timings.iter().any(|t| *t <= 0) { return Err("timings must be positive".into()); }
        if self.min_duration_ms > self.max_duration_ms {
            return Err("min_duration_ms exceeds max_duration_ms".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyEvent { pub at_ms: i64, pub kind: &'static str, pub detail: String }

fn truncate(text: &str, limit: usize) -> &str {
    let mut end = text.len().min(limit);
    while !text.is_char_boundary(end) { end -= 1; }
    &text[..end]
}

fn bounded(text: &str) -> String { truncate(text, MAX_REASON_BYTES).to_owned() }

struct State {
    trips: BTreeSet<String>,
    generation: u64,
    stop_confirmed: bool,
    stop_requested_at: Option<i64>,
    interlocks: BTreeMap<String, bool>,
    last_heartbeat: Option<i64>,
    last_feedback_ts: Option<i64>,
    feedback_changed_at: i64,
    commanded: Option<BTreeMap<String, f64>>,
    settle_at: i64,
    audit: VecDeque<SafetyEvent>,
}

pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub struct SafetySupervisor {
    device: Arc<dyn ActuatorDevice>,
    config: SafetyConfig,
    clock: Clock,
    audit_limit: usize,
    /// Short critical sections only; never held across device I/O.
    state: Mutex<State>,
    /// Serialises `execute` and `reset`; never taken by a stop.
    motion: Mutex<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic elsewhere must never disable the stop path.
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl SafetySupervisor {
    pub fn new(device: Arc<dyn ActuatorDevice>, config: SafetyConfig, clock: Clock) -> Result<Self, String> {
        config.validate()?;
        let axes: BTreeSet<String> = device.axes().into_iter().collect();
        if axes.len() != device.axes().len() || axes != config.limits.keys().cloned().collect() {
            return Err("config limits must cover exactly the device axes".into());
        }
        let interlocks = config.interlocks.iter().map(|n| (n.clone(), false)).collect();
        let supervisor = Self {
            device, config, clock, audit_limit: 1024, motion: Mutex::new(()),
            state: Mutex::new(State {
                trips: BTreeSet::new(), generation: 0, stop_confirmed: false, stop_requested_at: None,
                interlocks, last_heartbeat: None, last_feedback_ts: None, feedback_changed_at: 0,
                commanded: None, settle_at: 0, audit: VecDeque::new(),
            }),
        };
        supervisor.trip("startup");
        Ok(supervisor)
    }

    fn now(&self) -> i64 { (self.clock)() }

    fn record(&self, state: &mut State, kind: &'static str, detail: &str) {
        if state.audit.len() == self.audit_limit { state.audit.pop_front(); }
        state.audit.push_back(SafetyEvent { at_ms: self.now(), kind, detail: bounded(detail) });
    }

    pub fn armed(&self) -> bool { lock(&self.state).trips.is_empty() }
    pub fn trip_reasons(&self) -> BTreeSet<String> { lock(&self.state).trips.clone() }
    pub fn stop_confirmed(&self) -> bool { lock(&self.state).stop_confirmed }
    pub fn audit_log(&self) -> Vec<SafetyEvent> { lock(&self.state).audit.iter().cloned().collect() }
    pub fn config(&self) -> &SafetyConfig { &self.config }

    // -- stop path ------------------------------------------------------
    fn trip(&self, reason: &str) -> bool {
        let reason = bounded(reason);
        {
            let mut state = lock(&self.state);
            let new = state.trips.insert(reason.clone());
            state.generation += 1;
            state.commanded = None;
            if new { self.record(&mut state, "trip", &reason); }
        }
        self.command_stop()
    }

    fn command_stop(&self) -> bool {
        let result = self.device.safe_stop();
        let now = self.now();
        let mut state = lock(&self.state);
        state.stop_requested_at = Some(now);
        match result {
            Ok(()) => {
                state.stop_confirmed = true;
                self.record(&mut state, "stop", "safe_stop commanded");
                true
            }
            Err(error) => {
                state.stop_confirmed = false;
                state.trips.insert("stop:failed".into());
                self.record(&mut state, "stop_failed", &error.0);
                false
            }
        }
    }

    /// Latch a stop from `source` immediately. Safe from any thread; never
    /// waits for motion. Returns whether the device accepted the stop; the
    /// supervisor stays latched either way.
    pub fn emergency_stop(&self, source: &str, detail: &str) -> bool {
        let source = if source.is_empty() { "unknown" } else { source };
        let reason = if detail.is_empty() { format!("estop:{source}") } else { format!("estop:{source}:{detail}") };
        self.trip(&reason)
    }

    // -- inputs ---------------------------------------------------------
    pub fn heartbeat(&self) { let now = self.now(); lock(&self.state).last_heartbeat = Some(now); }

    pub fn set_interlock(&self, name: &str, closed: bool) -> Result<(), String> {
        {
            let mut state = lock(&self.state);
            let Some(current) = state.interlocks.get_mut(name) else { return Err("unknown interlock".into()) };
            let changed = *current != closed;
            *current = closed;
            if changed {
                let detail = format!("{name}={}", if closed { "closed" } else { "open" });
                self.record(&mut state, "interlock", &detail);
            }
        }
        if !closed { self.trip(&format!("interlock:{name}")); }
        Ok(())
    }

    // -- conditions -----------------------------------------------------
    fn conditions(&self, feedback: Option<&DeviceState>, now: i64) -> Vec<String> {
        let mut problems = Vec::new();
        let (heartbeat, open, commanded, settle_at, tripped, stop_at, confirmed, age) = {
            let mut state = lock(&self.state);
            let mut age = 0;
            if let Some(fb) = feedback {
                if state.last_feedback_ts != Some(fb.timestamp_ms) {
                    state.last_feedback_ts = Some(fb.timestamp_ms);
                    state.feedback_changed_at = now;
                }
                age = now - state.feedback_changed_at;
            }
            let open: Vec<String> = state.interlocks.iter().filter(|(_, c)| !**c).map(|(n, _)| n.clone()).collect();
            (state.last_heartbeat, open, state.commanded.clone(), state.settle_at, !state.trips.is_empty(),
             state.stop_requested_at, state.stop_confirmed, age)
        };
        if heartbeat.is_none_or(|h| now - h > self.config.heartbeat_timeout_ms) {
            problems.push("watchdog:heartbeat".to_owned());
        }
        problems.extend(open.iter().map(|n| format!("interlock:{n}")));
        let Some(fb) = feedback else {
            problems.push("feedback:unavailable".into());
            return problems;
        };
        if age > self.config.feedback_timeout_ms { problems.push("feedback:stale".into()); }
        if fb.fault.is_some() { problems.push("device:fault".into()); }
        if fb.axes.keys().ne(self.config.limits.keys()) {
            problems.push("feedback:axes".into());
            return problems;
        }
        for (axis, limits) in &self.config.limits {
            let measured = fb.axes[axis];
            if !(measured.position.is_finite() && measured.velocity.is_finite()) {
                problems.push(format!("feedback:invalid:{axis}"));
                continue;
            }
            if !(limits.min_position..=limits.max_position).contains(&measured.position) {
                problems.push(format!("envelope:position:{axis}"));
            }
            if measured.velocity.abs() > limits.max_velocity {
                problems.push(format!("envelope:velocity:{axis}"));
            }
            if let Some(target) = commanded.as_ref().and_then(|c| c.get(axis)) {
                if now >= settle_at && (measured.position - target).abs() > limits.max_following_error {
                    problems.push(format!("following_error:{axis}"));
                }
            }
        }
        if tripped && !fb.stopped && stop_at.is_some_and(|t| now - t > self.config.stop_timeout_ms) {
            problems.push("stop:unverified".into());
        }
        if tripped && !confirmed { problems.push("stop:unconfirmed".into()); }
        problems
    }

    /// One watchdog cycle: trip on every unsafe condition and return them.
    pub fn check(&self) -> Vec<String> {
        let now = self.now();
        let feedback = self.device.read_state().ok();
        let problems = self.conditions(feedback.as_ref(), now);
        let armed = self.armed();
        for problem in &problems {
            let retry = problem == "stop:unverified" || problem == "stop:unconfirmed";
            if retry || armed || !self.trip_reasons().contains(problem) { self.trip(problem); }
        }
        problems
    }

    // -- motion ---------------------------------------------------------
    fn validate(&self, positions: &BTreeMap<String, f64>, duration_ms: i64,
                feedback: &DeviceState) -> Result<(), SafetyRejected> {
        if !(self.config.min_duration_ms..=self.config.max_duration_ms).contains(&duration_ms) {
            return Err(SafetyRejected("duration outside bounds".into()));
        }
        if positions.keys().ne(self.config.limits.keys()) {
            return Err(SafetyRejected("setpoint must name every axis exactly once".into()));
        }
        for (axis, limits) in &self.config.limits {
            let target = positions[axis];
            if !target.is_finite() { return Err(SafetyRejected(format!("non-finite setpoint for {axis}"))); }
            if !(limits.min_position..=limits.max_position).contains(&target) {
                return Err(SafetyRejected(format!("position outside envelope for {axis}")));
            }
            let speed = (target - feedback.axes[axis].position).abs() * 1000.0 / duration_ms as f64;
            if !speed.is_finite() || speed > limits.max_velocity {
                return Err(SafetyRejected(format!("implied velocity exceeds limit for {axis}")));
            }
        }
        Ok(())
    }

    /// Validate and send one setpoint.
    pub fn execute(&self, positions: &BTreeMap<String, f64>, duration_ms: i64) -> Result<(), SafetyRejected> {
        let _motion = lock(&self.motion);
        let generation = {
            let state = lock(&self.state);
            if !state.trips.is_empty() {
                let reasons: Vec<_> = state.trips.iter().cloned().collect();
                return Err(SafetyRejected(format!("supervisor stopped: {}", reasons.join(","))));
            }
            state.generation
        };
        let now = self.now();
        let feedback = self.device.read_state().ok();
        let problems: Vec<String> = self.conditions(feedback.as_ref(), now).into_iter()
            .filter(|p| !p.starts_with("following_error")).collect();
        if !problems.is_empty() {
            for problem in &problems { self.trip(problem); }
            return Err(SafetyRejected(format!("unsafe condition: {}", problems.join(","))));
        }
        let feedback = feedback.expect("conditions report missing feedback");
        if let Err(rejected) = self.validate(positions, duration_ms, &feedback) {
            let mut state = lock(&self.state);
            self.record(&mut state, "rejected", &rejected.0);
            return Err(rejected);
        }
        {
            let mut state = lock(&self.state);
            if state.generation != generation || !state.trips.is_empty() {
                return Err(SafetyRejected("supervisor stopped".into()));
            }
            state.commanded = Some(positions.clone());
            state.settle_at = now + duration_ms + self.config.settle_ms;
            self.record(&mut state, "motion", &format!("{duration_ms}ms {positions:?}"));
        }
        let applied = self.device.apply(positions, duration_ms);
        if applied.is_err() { self.trip("device:apply_failed"); }
        if lock(&self.state).generation != generation {
            // A stop arrived while apply was in flight: stop again so it wins.
            self.command_stop();
            return Err(SafetyRejected(if applied.is_err() { "device rejected setpoint" }
                                      else { "stopped during motion" }.into()));
        }
        Ok(())
    }

    // -- reset ----------------------------------------------------------
    /// Clear a latched stop. Refused unless every condition is healthy.
    pub fn reset(&self, operator: &str) -> Result<(), SafetyRejected> {
        if operator.is_empty() || operator.len() > 64 {
            return Err(SafetyRejected("operator identity required".into()));
        }
        let _motion = lock(&self.motion);
        let now = self.now();
        let feedback = self.device.read_state().ok();
        lock(&self.state).commanded = None;
        let mut problems: Vec<String> = self.conditions(feedback.as_ref(), now).into_iter()
            .filter(|p| p != "stop:unverified").collect();
        if feedback.as_ref().is_some_and(|fb| !fb.stopped) { problems.push("device:not_stopped".into()); }
        if !problems.is_empty() {
            let mut state = lock(&self.state);
            self.record(&mut state, "reset_refused", &format!("{operator}: {}", problems.join(",")));
            return Err(SafetyRejected(format!("reset refused: {}", problems.join(","))));
        }
        let generation = lock(&self.state).generation;
        if self.device.release().is_err() {
            self.trip("device:release_failed");
            return Err(SafetyRejected("device refused release".into()));
        }
        let raced = {
            let mut state = lock(&self.state);
            if state.generation == generation {
                let cleared: Vec<_> = std::mem::take(&mut state.trips).into_iter().collect();
                self.record(&mut state, "reset", &format!("{operator} cleared {}", cleared.join(",")));
                false
            } else { true }
        };
        if raced {
            self.command_stop();
            return Err(SafetyRejected("trip during reset".into()));
        }
        Ok(())
    }
}

/// Routes MRP `stop` actions to supervised devices by target name.
///
/// A target with no registered supervisor stops *every* device, because an
/// unknown target must fail safe.
#[derive(Clone, Default)]
pub struct StopRouter { devices: HashMap<String, Arc<SafetySupervisor>> }

impl StopRouter {
    pub fn new(devices: impl IntoIterator<Item = (String, Arc<SafetySupervisor>)>) -> Self {
        Self { devices: devices.into_iter().collect() }
    }

    pub fn is_empty(&self) -> bool { self.devices.is_empty() }

    /// Stop `target` (or everything). Returns how many devices confirmed the stop.
    pub fn stop(&self, source: &str, target: &str) -> usize {
        let detail = truncate(target, 64);
        match self.devices.get(target) {
            Some(device) => usize::from(device.emergency_stop(source, detail)),
            None => self.devices.values().filter(|d| d.emergency_stop(source, detail)).count(),
        }
    }
}

/// Deterministic simulated actuator with fault injection, mirroring the
/// Python `SimulatedActuator`. Moves instantly to each setpoint.
pub mod simulated {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    pub struct Faults {
        pub stop_fails: AtomicBool,
        pub stop_ignored: AtomicBool,
        pub apply_fails: AtomicBool,
        pub read_fails: AtomicBool,
        pub freeze_feedback: AtomicBool,
        pub accept_unpowered: AtomicBool,
        pub drift: Mutex<f64>,
        pub fault: Mutex<Option<String>>,
        /// When set, `apply` blocks until the gate receives a message.
        pub apply_gate: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    struct Inner {
        positions: BTreeMap<String, f64>,
        velocities: BTreeMap<String, f64>,
        stopped: bool,
        powered: bool,
        frozen_at: Option<i64>,
    }

    pub struct SimulatedActuator {
        axes: Vec<String>,
        clock: Clock,
        inner: Mutex<Inner>,
        pub faults: Faults,
        pub calls: Mutex<Vec<String>>,
    }

    impl SimulatedActuator {
        pub fn new(axes: &[&str], clock: Clock, initial: &[(&str, f64)]) -> Self {
            let positions = axes.iter().map(|a| {
                let start = initial.iter().find(|(n, _)| n == a).map_or(0.0, |(_, v)| *v);
                (a.to_string(), start)
            }).collect();
            let velocities = axes.iter().map(|a| (a.to_string(), 0.0)).collect();
            Self { axes: axes.iter().map(|a| a.to_string()).collect(), clock,
                   inner: Mutex::new(Inner { positions, velocities, stopped: true, powered: false, frozen_at: None }),
                   faults: Faults::default(), calls: Mutex::new(Vec::new()) }
        }
        pub fn count(&self, name: &str) -> usize { lock(&self.calls).iter().filter(|c| *c == name).count() }
        pub fn last_call(&self) -> Option<String> { lock(&self.calls).last().cloned() }
        pub fn settle(&self) { lock(&self.inner).velocities.values_mut().for_each(|v| *v = 0.0); }
    }

    impl ActuatorDevice for SimulatedActuator {
        fn axes(&self) -> Vec<String> { self.axes.clone() }

        fn apply(&self, positions: &BTreeMap<String, f64>, duration_ms: i64) -> Result<(), DeviceError> {
            let gate = lock(&self.faults.apply_gate).take();
            if let Some(gate) = gate { let _ = gate.recv_timeout(std::time::Duration::from_secs(5)); }
            lock(&self.calls).push("apply".into());
            if self.faults.apply_fails.load(Ordering::SeqCst) { return Err(DeviceError("simulated apply failure".into())); }
            let mut inner = lock(&self.inner);
            if !inner.powered && !self.faults.accept_unpowered.load(Ordering::SeqCst) {
                return Err(DeviceError("motion power is off".into()));
            }
            for (axis, target) in positions {
                let delta = target - inner.positions[axis];
                inner.velocities.insert(axis.clone(), delta * 1000.0 / duration_ms as f64);
                inner.positions.insert(axis.clone(), *target);
            }
            inner.stopped = false;
            Ok(())
        }

        fn safe_stop(&self) -> Result<(), DeviceError> {
            lock(&self.calls).push("safe_stop".into());
            if self.faults.stop_fails.load(Ordering::SeqCst) { return Err(DeviceError("simulated stop failure".into())); }
            if self.faults.stop_ignored.load(Ordering::SeqCst) { return Ok(()); }
            let mut inner = lock(&self.inner);
            inner.velocities.values_mut().for_each(|v| *v = 0.0);
            inner.stopped = true;
            inner.powered = false;
            Ok(())
        }

        fn release(&self) -> Result<(), DeviceError> {
            lock(&self.calls).push("release".into());
            lock(&self.inner).powered = true;
            Ok(())
        }

        fn read_state(&self) -> Result<DeviceState, DeviceError> {
            if self.faults.read_fails.load(Ordering::SeqCst) { return Err(DeviceError("simulated feedback failure".into())); }
            let mut inner = lock(&self.inner);
            let mut now = (self.clock)();
            if self.faults.freeze_feedback.load(Ordering::SeqCst) {
                now = *inner.frozen_at.get_or_insert(now);
            } else {
                inner.frozen_at = None;
            }
            let drift = *lock(&self.faults.drift);
            let axes = self.axes.iter().map(|a| (a.clone(), AxisState {
                position: inner.positions[a] + drift, velocity: inner.velocities[a] })).collect();
            Ok(DeviceState { axes, timestamp_ms: now, stopped: inner.stopped, fault: lock(&self.faults.fault).clone() })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::simulated::SimulatedActuator;
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    struct Rig { clock: Arc<AtomicI64>, device: Arc<SimulatedActuator>, sup: Arc<SafetySupervisor> }

    impl Rig {
        fn new(interlocks: &[&str]) -> Self {
            let clock = Arc::new(AtomicI64::new(1_000));
            let c = Arc::clone(&clock);
            let clock_fn: Clock = Arc::new(move || c.load(Ordering::SeqCst));
            let device = Arc::new(SimulatedActuator::new(&["elbow", "shoulder"], Arc::clone(&clock_fn), &[("elbow", 1.0)]));
            let limits = BTreeMap::from([
                ("shoulder".to_owned(), AxisLimits::new(-1.0, 1.0, 2.0, 0.05).unwrap()),
                ("elbow".to_owned(), AxisLimits::new(0.0, 2.0, 1.0, 0.05).unwrap()),
            ]);
            let config = SafetyConfig::new(limits, interlocks.iter().map(|s| s.to_string()).collect()).unwrap();
            let sup = Arc::new(SafetySupervisor::new(device.clone(), config, clock_fn).unwrap());
            Self { clock, device, sup }
        }
        fn advance(&self, ms: i64) { self.clock.fetch_add(ms, Ordering::SeqCst); }
        fn arm(&self) {
            for name in &self.sup.config().interlocks { self.sup.set_interlock(name, true).unwrap(); }
            self.sup.heartbeat();
            self.sup.reset("operator-1").unwrap();
            assert!(self.sup.armed());
        }
    }

    fn sp(shoulder: f64, elbow: f64) -> BTreeMap<String, f64> {
        BTreeMap::from([("shoulder".to_owned(), shoulder), ("elbow".to_owned(), elbow)])
    }

    #[test]
    fn starts_latched_and_reset_is_gated() {
        let rig = Rig::new(&["door"]);
        assert_eq!(rig.sup.trip_reasons(), BTreeSet::from(["startup".to_owned()]));
        assert_eq!(rig.device.count("safe_stop"), 1);
        assert!(rig.sup.execute(&sp(0.0, 1.0), 100).is_err());
        assert!(rig.sup.reset("op").is_err());
        rig.sup.heartbeat();
        assert!(rig.sup.reset("op").unwrap_err().0.contains("interlock:door"));
        rig.sup.set_interlock("door", true).unwrap();
        assert!(rig.sup.reset("").is_err());
        rig.sup.reset("op").unwrap();
        assert!(rig.sup.armed());
        assert_eq!(rig.device.count("apply"), 0);
    }

    #[test]
    fn config_validation() {
        assert!(AxisLimits::new(1.0, 1.0, 1.0, 0.1).is_err());
        assert!(AxisLimits::new(0.0, f64::NAN, 1.0, 0.1).is_err());
        assert!(AxisLimits::new(0.0, 1.0, 0.0, 0.1).is_err());
        let limits = BTreeMap::from([("a".to_owned(), AxisLimits::new(0.0, 1.0, 1.0, 0.1).unwrap())]);
        assert!(SafetyConfig::new(limits.clone(), vec!["x".into(), "x".into()]).is_err());
        let clock: Clock = Arc::new(|| 0);
        let device = Arc::new(SimulatedActuator::new(&["b"], Arc::clone(&clock), &[]));
        assert!(SafetySupervisor::new(device, SafetyConfig::new(limits, vec![]).unwrap(), clock).is_err());
    }

    #[test]
    fn envelope_rejects_without_moving_or_tripping() {
        let rig = Rig::new(&[]);
        rig.arm();
        for (positions, duration) in [
            (sp(1.01, 1.0), 1000), (sp(0.0, -0.01), 1000), (sp(f64::NAN, 1.0), 1000),
            (sp(f64::INFINITY, 1.0), 1000), (sp(0.0, 2.0), 900), (sp(0.0, 1.0), 0), (sp(0.0, 1.0), 10_001),
            (BTreeMap::from([("shoulder".to_owned(), 0.0)]), 1000),
        ] {
            assert!(rig.sup.execute(&positions, duration).is_err(), "{positions:?} {duration}");
        }
        assert_eq!(rig.device.count("apply"), 0);
        assert!(rig.sup.armed());
        rig.sup.execute(&sp(0.0, 2.0), 1000).unwrap();
        assert_eq!(rig.device.count("apply"), 1);
    }

    #[test]
    fn estop_latches_and_reset_rearms() {
        let rig = Rig::new(&[]);
        rig.arm();
        assert!(rig.sup.emergency_stop("pendant", "button"));
        assert!(rig.sup.trip_reasons().contains("estop:pendant:button"));
        assert!(rig.sup.execute(&sp(0.0, 1.0), 100).is_err());
        rig.sup.heartbeat();
        rig.sup.reset("op").unwrap();
        assert!(rig.sup.armed());
    }

    #[test]
    fn estop_does_not_wait_for_in_flight_apply_and_wins_race() {
        let rig = Rig::new(&[]);
        rig.arm();
        let (tx, rx) = std::sync::mpsc::channel();
        *rig.device.faults.apply_gate.lock().unwrap() = Some(rx);
        rig.device.faults.accept_unpowered.store(true, Ordering::SeqCst);
        let sup = Arc::clone(&rig.sup);
        let mover = std::thread::spawn(move || sup.execute(&sp(0.2, 1.0), 1000));
        std::thread::sleep(std::time::Duration::from_millis(50));
        let started = Instant::now();
        rig.sup.emergency_stop("remote", "");
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
        tx.send(()).unwrap();
        assert!(mover.join().unwrap().is_err());
        assert_eq!(rig.device.last_call().as_deref(), Some("safe_stop"));
        assert!(rig.device.read_state().unwrap().stopped);
    }

    #[test]
    fn trip_during_reset_keeps_latch() {
        struct EstopOnRelease { inner: SimulatedActuator, sup: OnceLock<std::sync::Weak<SafetySupervisor>> }
        impl ActuatorDevice for EstopOnRelease {
            fn axes(&self) -> Vec<String> { self.inner.axes() }
            fn apply(&self, p: &BTreeMap<String, f64>, d: i64) -> Result<(), DeviceError> { self.inner.apply(p, d) }
            fn safe_stop(&self) -> Result<(), DeviceError> { self.inner.safe_stop() }
            fn read_state(&self) -> Result<DeviceState, DeviceError> { self.inner.read_state() }
            fn release(&self) -> Result<(), DeviceError> {
                self.inner.release()?;
                if let Some(sup) = self.sup.get().and_then(|w| w.upgrade()) { sup.emergency_stop("concurrent", ""); }
                Ok(())
            }
        }
        let clock: Clock = Arc::new(|| 5);
        let device = Arc::new(EstopOnRelease { inner: SimulatedActuator::new(&["a"], Arc::clone(&clock), &[]),
                                               sup: OnceLock::new() });
        let limits = BTreeMap::from([("a".to_owned(), AxisLimits::new(-1.0, 1.0, 1.0, 0.1).unwrap())]);
        let sup = Arc::new(SafetySupervisor::new(device.clone(), SafetyConfig::new(limits, vec![]).unwrap(), clock).unwrap());
        let _ = device.sup.set(Arc::downgrade(&sup));
        sup.heartbeat();
        assert_eq!(sup.reset("op").unwrap_err().0, "trip during reset");
        assert!(!sup.armed());
        assert_eq!(device.inner.last_call().as_deref(), Some("safe_stop"));
    }

    #[test]
    fn failed_stop_stays_latched_until_retry_succeeds() {
        let rig = Rig::new(&[]);
        rig.arm();
        rig.device.faults.stop_fails.store(true, Ordering::SeqCst);
        assert!(!rig.sup.emergency_stop("pendant", ""));
        assert!(rig.sup.trip_reasons().contains("stop:failed"));
        rig.sup.heartbeat();
        assert!(rig.sup.reset("op").is_err());
        rig.device.faults.stop_fails.store(false, Ordering::SeqCst);
        rig.sup.check();
        assert!(rig.sup.stop_confirmed());
        rig.sup.heartbeat();
        rig.sup.reset("op").unwrap();
    }

    #[test]
    fn watchdog_conditions_trip() {
        let rig = Rig::new(&[]);
        rig.arm();
        for _ in 0..5 { rig.advance(200); rig.sup.heartbeat(); assert!(rig.sup.check().is_empty()); }
        rig.advance(251);
        assert!(rig.sup.check().contains(&"watchdog:heartbeat".to_owned()));
        assert!(!rig.sup.armed());

        type Inject = fn(&SimulatedActuator);
        let cases: [(&str, Inject); 4] = [
            ("feedback:unavailable", |d| d.faults.read_fails.store(true, Ordering::SeqCst)),
            ("device:fault", |d| *d.faults.fault.lock().unwrap() = Some("overcurrent".into())),
            ("envelope:position:elbow", |d| *d.faults.drift.lock().unwrap() = 1.5),
            ("feedback:stale", |d| d.faults.freeze_feedback.store(true, Ordering::SeqCst)),
        ];
        for (expected, inject) in cases {
            let rig = Rig::new(&[]);
            rig.arm();
            inject(&rig.device);
            rig.sup.check();
            rig.advance(101);
            rig.sup.heartbeat();
            let found = rig.sup.check();
            assert!(rig.sup.trip_reasons().contains(expected), "{expected}: {found:?}");
        }
    }

    #[test]
    fn following_error_trips_after_settle() {
        let rig = Rig::new(&[]);
        rig.arm();
        rig.sup.execute(&sp(0.5, 1.0), 500).unwrap();
        rig.device.settle();
        *rig.device.faults.drift.lock().unwrap() = 0.1;
        rig.advance(400);
        rig.sup.heartbeat();
        assert!(rig.sup.check().is_empty());
        rig.advance(400);
        rig.sup.heartbeat();
        assert!(rig.sup.check().contains(&"following_error:shoulder".to_owned()));
    }

    #[test]
    fn unverified_stop_is_detected_and_retried() {
        let rig = Rig::new(&[]);
        rig.arm();
        rig.sup.execute(&sp(0.2, 1.0), 200).unwrap();
        rig.device.faults.stop_ignored.store(true, Ordering::SeqCst);
        rig.sup.emergency_stop("pendant", "");
        rig.advance(501);
        rig.sup.heartbeat();
        assert!(rig.sup.check().contains(&"stop:unverified".to_owned()));
        assert!(rig.sup.reset("op").is_err());
        rig.device.faults.stop_ignored.store(false, Ordering::SeqCst);
        rig.advance(501);
        rig.sup.heartbeat();
        rig.sup.check();
        rig.sup.reset("op").unwrap();
    }

    #[test]
    fn interlock_open_trips_and_close_does_not_rearm() {
        let rig = Rig::new(&["door", "light_curtain"]);
        rig.arm();
        rig.sup.set_interlock("light_curtain", false).unwrap();
        assert!(!rig.sup.armed());
        rig.sup.heartbeat();
        assert!(rig.sup.reset("op").is_err());
        rig.sup.set_interlock("light_curtain", true).unwrap();
        assert!(!rig.sup.armed());
        rig.sup.reset("op").unwrap();
        assert!(rig.sup.set_interlock("window", true).is_err());
    }

    #[test]
    fn router_stops_named_target_or_everything() {
        let (a, b) = (Rig::new(&[]), Rig::new(&[]));
        a.arm();
        b.arm();
        let router = StopRouter::new([("arm-1".to_owned(), Arc::clone(&a.sup)), ("arm-2".to_owned(), Arc::clone(&b.sup))]);
        assert_eq!(router.stop("mrp:x", "arm-1"), 1);
        assert!(!a.sup.armed() && b.sup.armed());
        assert_eq!(router.stop("mrp:x", "unknown-target"), 2);
        assert!(!b.sup.armed());
    }
}
