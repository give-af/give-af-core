use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Err = 3,
}

static MIN_LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);

pub fn set_level(l: Level) {
    MIN_LEVEL.store(l as u8, Ordering::SeqCst);
}

fn emit(level: Level, args: std::fmt::Arguments) {
    if (level as u8) < MIN_LEVEL.load(Ordering::SeqCst) {
        return;
    }
    let tag = match level {
        Level::Debug => "DEBUG",
        Level::Info => "INFO",
        Level::Warn => "WARN",
        Level::Err => "ERROR",
    };
    eprintln!("[{tag}] {args}");
}

macro_rules! log_impl {
    ($name:ident, $level:expr) => {
        pub fn $name(args: std::fmt::Arguments) {
            emit($level, args);
        }
    };
}
log_impl!(debug, Level::Debug);
log_impl!(info, Level::Info);
log_impl!(warn, Level::Warn);
log_impl!(err, Level::Err);

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => { $crate::log::info(format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => { $crate::log::warn(format_args!($($arg)*)) };
}
#[macro_export]
macro_rules! log_err {
    ($($arg:tt)*) => { $crate::log::err(format_args!($($arg)*)) };
}
