use std::{fmt, io::Write, sync::Mutex};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span::{Attributes, Id, Record},
};

pub struct Audit<W>(pub Mutex<W>);

#[derive(Default)]
struct Line {
    status: u64,
    route: &'static str,
    latency_ms: u64,
}
impl Visit for Line {
    fn record_debug(&mut self, _: &Field, _: &dyn fmt::Debug) {}
    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "status" => self.status = value,
            "latency_ms" => self.latency_ms = value,
            _ => (),
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "route" {
            self.route = match value {
                "dav" => "dav",
                "auth" => "auth",
                "health" => "health",
                _ => "other",
            };
        }
    }
}
impl<W: Write + Send + 'static> Subscriber for Audit<W> {
    fn enabled(&self, meta: &Metadata<'_>) -> bool {
        meta.is_event() && meta.target() == "sync_access"
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let mut line = Line::default();
        event.record(&mut line);
        if let Ok(mut writer) = self.0.lock() {
            let _ = writeln!(writer, "{} {} {}", line.status, line.route, line.latency_ms);
        }
    }
}
