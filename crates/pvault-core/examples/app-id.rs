//! Prints the app id this build has compiled in (`PVAULT_APP_ID` of the deployment profile,
//! docs/SELF-HOSTING.md §3; `org.example.pvault` without one), so that it can be checked without
//! opening the profile:
//!
//! ```sh
//! cargo run -q -p pvault-core --example app-id
//! ```
//!
//! Every name derived from it follows: the desktop window's app id and `<app id>.prompt`, the
//! `.desktop` file and icon names, the native-messaging host name, the Windows assembly identity.

fn main() {
    println!("{}", pvault_core::deployment::APP_ID);
}
