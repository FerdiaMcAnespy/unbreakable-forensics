//! The viewer's pages, one module per page. Each adds its own `impl App` block; the page
//! switch in `app.rs` calls them.

mod channels;
mod code_pages;
mod compare_runs;
mod findings;
mod hook_triage;
mod images;
mod jobs;
mod kernel_code;
mod linked;
mod map_view;
mod memory_map;
mod messages;
mod overview;
mod page_perms;
mod passwords_view;
mod phone_view;
mod process_triage;
mod processes;
mod raw;
mod rebuild;
mod search_view;
mod sources;
mod threats;
mod timeline;
mod tools;
