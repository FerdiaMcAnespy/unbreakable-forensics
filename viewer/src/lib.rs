//! Read-only access to an Unbreakable Forensics viewer bundle and its RAM image.
//!
//! Nothing in this crate writes to the bundle or the image: the bundle is opened
//! with SQLite's read-only flag and the image is memory-mapped read-only. The
//! viewer shows what the Python tool recorded and the user's own searches; it
//! adds no interpretation of its own. The only files it writes are the examiner's
//! tags file (`viewer-tags.json`), CSV exports the user asks for, the street
//! map page the Map tab writes on request, and a new folder for each region the user
//! exports for Ghidra or IDA (it refuses a folder that already exists).

pub mod bundle;
pub mod check;
pub mod codeview;
pub mod compareview;
pub mod disasm;
pub mod discover;
pub mod export;
pub mod help;
pub mod hex;
pub mod hookview;
pub mod image;
pub mod ipcview;
pub mod kcode;
pub mod launch;
pub mod map;
pub mod memview;
pub mod model;
pub mod pagepermview;
pub mod pageview;
pub mod passwords;
pub mod phone;
pub mod procview;
pub mod search;
pub mod signatures;
pub mod tags;
pub mod triageview;
