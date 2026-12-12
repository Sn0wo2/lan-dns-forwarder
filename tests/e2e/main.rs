#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::exhaustive_enums,
    clippy::exhaustive_structs,
    clippy::missing_const_for_fn,
    clippy::missing_panics_doc,
    clippy::single_call_fn,
    clippy::significant_drop_tightening,
    clippy::unused_async,
    clippy::unseparated_literal_suffix,
    unreachable_pub
)]

mod common;
mod failover;
mod limits;
mod routing;
mod servers;
mod transport;
