//! The viewer bundle (`viewer.sqlite`) written by `unbreakableforensics bundle`, opened read-only.

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const FORMAT_PREFIX: &str = "unbreakableforensics-viewer/";
pub const SUPPORTED: &[&str] = &[
    "unbreakableforensics-viewer/1",
    "unbreakableforensics-viewer/2",
    "unbreakableforensics-viewer/3",
    "unbreakableforensics-viewer/4",
    "unbreakableforensics-viewer/5",
    "unbreakableforensics-viewer/6",
    "unbreakableforensics-viewer/7",
    "unbreakableforensics-viewer/8",
    "unbreakableforensics-viewer/9",
    "unbreakableforensics-viewer/10",
    "unbreakableforensics-viewer/11",
    "unbreakableforensics-viewer/12",
];

/// Far above a real `viewer.sqlite.sha256` (one line of under 100 bytes); a larger file is refused.
pub const MAX_HASH_FILE: u64 = 1 << 20;

pub struct Bundle {
    db: Connection,
    pub path: PathBuf,
    pub meta: BTreeMap<String, String>,
    /// Rows each table reader left out because a cell had the wrong type, by table; never silent.
    not_read: RefCell<BTreeMap<&'static str, usize>>,
}

/// What the `.sha256` file beside the bundle says, compared with the bundle's own hash.
#[derive(Debug, PartialEq, Eq)]
pub enum HashCheck {
    Matches,
    Differs { recorded: String, actual: String },
    NoRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRun {
    pub first: u64,
    pub end: u64,
    pub class: String,
    pub detail: String,
    pub memory_label: String,
    /// Pages in the run as the RAM map counted them; with first and end it gives the capture's page size.
    pub pages: u64,
}

impl Bundle {
    pub fn open(path: &Path) -> Result<Bundle, String> {
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
        // The Python tool writes tables and indexes only. A view can stand in for any table and
        // yield rows without end, so a file that holds one is not read at all.
        let programmed: i64 = db
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('view', 'trigger')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("not a viewer bundle: {e}"))?;
        if programmed > 0 {
            return Err(
                "not a viewer bundle: it holds a view or a trigger, which the Python tool never \
                 writes"
                    .to_string(),
            );
        }
        let meta: BTreeMap<String, String> = {
            let mut st = db
                .prepare("SELECT key, value FROM meta")
                .map_err(|e| format!("not a viewer bundle: {e}"))?;
            let rows = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<_, _>>().map_err(|e| e.to_string())?
        };
        let format = meta.get("format").cloned().unwrap_or_default();
        if !SUPPORTED.contains(&format.as_str()) {
            return Err(format!(
                "bundle format {format:?} is not one this viewer reads"
            ));
        }
        Ok(Bundle {
            db,
            path: path.to_path_buf(),
            meta,
            not_read: RefCell::new(BTreeMap::new()),
        })
    }

    pub fn check_hash(&self) -> Result<HashCheck, String> {
        let side = self.path.with_extension("sqlite.sha256");
        if !side.exists() {
            return Ok(HashCheck::NoRecord);
        }
        let raw = crate::hookview::read_capped(&side, MAX_HASH_FILE)?;
        let text = String::from_utf8_lossy(&raw);
        let recorded = text.split_whitespace().next().unwrap_or("").to_string();
        let actual = crate::image::sha256_file(&self.path, |_, _| {}).map_err(|e| e.to_string())?;
        Ok(if recorded == actual {
            HashCheck::Matches
        } else {
            HashCheck::Differs { recorded, actual }
        })
    }

    /// Keeps the rows that read and records how many did not for `table`, so the count can be shown.
    fn kept<T>(
        &self,
        table: &'static str,
        rows: impl Iterator<Item = rusqlite::Result<T>>,
    ) -> Vec<T> {
        let mut out = Vec::new();
        let mut dropped = 0;
        for row in rows {
            match row {
                Ok(v) => out.push(v),
                Err(_) => dropped += 1,
            }
        }
        let mut not_read = self.not_read.borrow_mut();
        if dropped > 0 {
            not_read.insert(table, dropped);
        } else {
            not_read.remove(table);
        }
        out
    }

    /// Rows left out so far, by table, from the readers that have run.
    pub fn not_read_counts(&self) -> BTreeMap<&'static str, usize> {
        self.not_read.borrow().clone()
    }

    /// One line per table with rows left out, for the user; empty when every row was read.
    pub fn not_read_lines(&self) -> Vec<String> {
        self.not_read
            .borrow()
            .iter()
            .map(|(table, n)| {
                let rows = if *n == 1 { "row" } else { "rows" };
                format!(
                    "{table}: {n} {rows} not read (a cell of the wrong type or an unreadable row)"
                )
            })
            .collect()
    }

    fn counts(&self, sql: &str) -> Vec<(String, i64)> {
        let Ok(mut st) = self.db.prepare(sql) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                r.get(1)?,
            ))
        })
        .map(|rows| rows.filter_map(Result::ok).collect())
        .unwrap_or_default()
    }

    pub fn findings_by_finder(&self) -> Vec<(String, i64)> {
        self.counts("SELECT finder, COUNT(*) FROM findings GROUP BY finder ORDER BY finder")
    }

    pub fn findings_by_memory_label(&self) -> Vec<(String, i64)> {
        self.counts("SELECT memory_label, COUNT(*) FROM provenance GROUP BY memory_label ORDER BY memory_label")
    }

    /// Empty for format 1 bundles, which have no `temporary` column.
    pub fn findings_by_temporary(&self) -> Vec<(String, i64)> {
        self.counts(
            "SELECT temporary, COUNT(*) FROM provenance GROUP BY temporary ORDER BY temporary",
        )
    }

    /// Every location candidate the Python location step recorded, as map points.
    pub fn locations(&self) -> Vec<crate::map::MapPoint> {
        crate::map::load(&self.db)
    }

    pub fn page_run_at(&self, physical: u64) -> Option<PageRun> {
        let p = physical as i64;
        self.db
            .query_row(
                "SELECT first_physical_address, end_physical_address, class, detail, memory_label, pages FROM pages \
                 WHERE first_physical_address <= ?1 AND ?1 < end_physical_address \
                 ORDER BY first_physical_address DESC LIMIT 1",
                [p],
                |r| {
                    Ok(PageRun {
                        first: address_needed(r, 0)?,
                        end: address_needed(r, 1)?,
                        class: r.get(2)?,
                        detail: r.get(3)?,
                        memory_label: r.get(4)?,
                        pages: r.get::<_, Option<i64>>(5)?.unwrap_or(0).max(0) as u64,
                    })
                },
            )
            .optional()
            .ok()
            .flatten()
    }
}

/// One finding joined with its provenance row. Columns a format 1 bundle lacks are empty.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Finding {
    pub id: i64,
    pub finder: String,
    pub source: String,
    pub row_number: i64,
    pub physical_address: Option<u64>,
    pub virtual_address: Option<u64>,
    pub file_offset: Option<u64>,
    pub range_index: Option<i64>,
    pub kind: String,
    pub value: String,
    /// The source CSV row, as the JSON object the bundle stored.
    pub fields: String,
    pub memory_label: String,
    pub page_class: String,
    pub page_detail: String,
    pub pid: Option<i64>,
    pub process: String,
    pub app_role: String,
    pub app: String,
    pub temporary: String,
    pub basis: String,
    /// The report's assessment (believable, uncertain or unlikely); empty when not assessed.
    pub verdict: String,
    /// The signs behind the verdict, in the report's words.
    pub verdict_why: String,
    /// Plain-words readings of the value (interpret.py), one per line; empty when none.
    pub readings: String,
    /// Why the value does not read as text (readable.py); empty when it does.
    pub unreadable_why: String,
    /// Every sign behind the verdict, one per line as `effect: why` (for, against or neutral); empty when
    /// not assessed or the bundle was made before 0.54.0.
    pub verdict_signs: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Process {
    pub pid: Option<i64>,
    pub ppid: Option<i64>,
    pub name: String,
    pub uid: Option<i64>,
    pub state: String,
    pub threads: Option<i64>,
    pub kernel_thread: String,
    pub source: String,
    /// True when the bundle has the per-process columns below (format 7 and later). In an older bundle
    /// they are empty and the view says they were not recorded, never that they are blank.
    pub per_process: bool,
    /// Parent PIDs, nearest first, separated by " > "; the last part may say why the chain stops.
    pub parent_chain: String,
    /// The file the kernel records the process was started from (mm->exe_file), or why it is not known.
    pub exe_path: String,
    /// Seconds after boot the process started (task_struct.start_boottime); None when not read.
    pub start_seconds: Option<f64>,
    /// Age at the capture in seconds; None when unknown. A lower bound when `uptime_basis` starts with "lower bound".
    pub age_seconds: Option<f64>,
    pub uptime_basis: String,
    /// The app package guessed from the name alone; empty when none was guessed.
    pub package_guess: String,
    /// Rows in open-files.csv for this process; None when unknown.
    pub open_file_count: Option<i64>,
}

/// One open file of a process (bundle format 7 and later), as open-files.csv lists it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OpenFile {
    pub pid: Option<i64>,
    pub fd: Option<i64>,
    pub kind: String,
    pub name: String,
}

/// One row of the hidden process check (bundle format 7 and later): a PID the kernel's PID table and task
/// list do not agree on, or one that could not be checked.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HiddenProcessRow {
    pub pid: Option<i64>,
    pub kind: String,
    /// "yes" when the check counts the row as an indicator, "no" when not, empty when not recorded.
    pub indicator: String,
    pub comm: String,
    pub detail: String,
    pub timing: String,
}

/// One kernel check (system call table, SELinux, hidden processes, modules). `indicators` is None when
/// the check could not run, so unknown is never shown as zero.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KernelCheck {
    pub check: String,
    pub state: String,
    pub detail: String,
    pub indicators: Option<i64>,
    pub source: String,
    /// The kernel virtual address the check names (format 6 and later), for Go to: an exception vector
    /// indicator's target, the first flagged system call entry's target, or the first possible inline hook.
    pub address: Option<u64>,
    /// What that address is, as the Python tool wrote it.
    pub address_what: String,
}

/// One row of kernel-text-differences.csv (bundle format 6 and later): a run of kernel text words in the
/// capture that is not explained, a possible inline hook, or not compared. The hex fields hold at most
/// 64 bytes each; `length` covers the whole run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KernelTextRow {
    pub region: String,
    pub address: Option<u64>,
    pub physical_address: Option<u64>,
    pub length: Option<i64>,
    pub symbol: String,
    pub symbol_offset: Option<i64>,
    pub at_function_start: String,
    pub result: String,
    pub kind: String,
    pub mechanism_note: String,
    pub clean_hex: String,
    pub predicted_hex: String,
    pub ram_hex: String,
    pub ram_sha256: String,
    pub hook_shape: String,
    pub hook_target: Option<u64>,
    pub hook_target_class: String,
    pub page_table_copy_differs: String,
    /// The change shape the Python tool named for a run that stays not explained, such as
    /// "pointer authentication removed (NOP where the clean kernel has PACIASP)"; empty when it named
    /// none or the bundle is older than format 8.
    pub change_shape: String,
    pub source: String,
}

/// One changed code page in a process (bundle format 10 and later, from code-pages.csv): up to 256
/// bytes of RAM around the change and of what it is compared with (the pulled file or the Zygote's
/// page), as hex. `before_source` names the other side, or why there is none.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CodePageRow {
    pub pid: Option<i64>,
    pub process: String,
    pub file: String,
    pub file_offset: Option<i64>,
    /// The page's user-space virtual address.
    pub address: Option<u64>,
    pub state: String,
    pub explanation: String,
    pub zygote: String,
    /// "arm64", "x86_64" or another name the capture recorded.
    pub arch: String,
    /// Where in the page the bytes start.
    pub window_offset: Option<i64>,
    pub before_source: String,
    pub before_hex: String,
    pub after_hex: String,
    pub source: String,
}

/// One row of kernel-page-permissions.csv (bundle format 11 and later): a run of kernel
/// mappings read from the kernel's own page tables, with the tool's state for it (`result`). The
/// addresses are kept as text in the bundle, because a kernel address does not fit SQLite's signed
/// INTEGER. `writable` and `executable` are "yes", "no" or empty when a table could not be read.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PagePermRow {
    pub result: String,
    pub virtual_start: Option<u64>,
    pub virtual_end: Option<u64>,
    pub physical_address: Option<u64>,
    pub bytes: Option<i64>,
    pub mappings: Option<i64>,
    pub level: Option<i64>,
    pub writable: String,
    pub executable: String,
    /// The clean build's sections the row overlaps, and the permissions they predict.
    pub section: String,
    pub expected: String,
    pub ram_map_class: String,
    pub reason: String,
    pub source: String,
}

/// A 0x hex address as the bundle stores it (text, because a kernel address does not fit SQLite's
/// signed INTEGER); None when empty or not a number.
pub fn parse_address(text: &str) -> Option<u64> {
    let t = text.trim();
    let digits = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
    u64::from_str_radix(digits, 16).ok()
}

/// The plain name of a kernel check as the bundle stores it.
pub fn check_title(check: &str) -> String {
    match check {
        "syscall_table" => "System call table".into(),
        "selinux" => "SELinux".into(),
        "hidden_processes" => "Hidden processes".into(),
        "module_checks" => "Modules".into(),
        "permissive_domains" => "Permissive SELinux domains".into(),
        "exception_vectors" => "Exception vectors".into(),
        "hook_tables" => "Kernel hook tables".into(),
        "kernel_text" => "Kernel code (clean comparison)".into(),
        "kernel_page_permissions" => "Kernel page permissions".into(),
        other => other.replace('_', " "),
    }
}

fn text_of(r: &rusqlite::Row, i: usize) -> rusqlite::Result<String> {
    Ok(r.get::<_, Option<String>>(i)?.unwrap_or_default())
}

/// A REAL or INTEGER column as f64; anything else (NULL, text) as None.
fn real_of(r: &rusqlite::Row, i: usize) -> rusqlite::Result<Option<f64>> {
    Ok(match r.get::<_, rusqlite::types::Value>(i)? {
        rusqlite::types::Value::Real(x) => Some(x),
        rusqlite::types::Value::Integer(n) => Some(n as f64),
        _ => None,
    })
}

/// An INTEGER column as i64; anything else (NULL, text) as None.
fn integer_of(r: &rusqlite::Row, i: usize) -> rusqlite::Result<Option<i64>> {
    Ok(match r.get::<_, rusqlite::types::Value>(i)? {
        rusqlite::types::Value::Integer(n) => Some(n),
        _ => None,
    })
}

/// One process matched by a fixed rule for root or credential indicators (bundle format 4 and later).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProcessIndicator {
    pub pid: Option<i64>,
    pub name: String,
    pub rule: String,
    pub kind: String,
    pub strength: String,
    pub what: String,
}

/// One hit of an indicator file (bundle format 9 and later). It comes from a published list and is kept
/// apart from the rule-based process indicators, which come from the kernel's own records.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IndicatorMatch {
    pub pid: Option<i64>,
    pub process: String,
    pub kind: String,
    pub value: String,
    pub basis: String,
    pub where_found: String,
    pub matched_text: String,
    pub strength: String,
    pub note: String,
    pub collections: String,
    pub listed: String,
    pub indicator_file: String,
    /// "ram-map" (the kernel's records) or "app-memory" (text in memory).
    pub origin: String,
    pub region: String,
    pub virtual_address: String,
    pub wording: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Region {
    pub pid: Option<i64>,
    pub process: String,
    pub start: Option<u64>,
    pub end: Option<u64>,
    pub permissions: String,
    pub name: String,
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Source {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    pub rows: Option<i64>,
}

/// An address or offset column: an INTEGER, or the 0x text the Python tool writes when the number does not fit
/// SQLite's signed INTEGER (an arm64 or x86_64 kernel address is above 2^63). Anything else is None.
fn address_of(r: &rusqlite::Row, i: usize) -> rusqlite::Result<Option<u64>> {
    Ok(match r.get::<_, rusqlite::types::Value>(i)? {
        rusqlite::types::Value::Integer(n) => Some(n as u64),
        rusqlite::types::Value::Text(t) => parse_address(&t),
        _ => None,
    })
}

/// As `address_of`, for a column a row cannot do without: the row is an error when it holds no number.
fn address_needed(r: &rusqlite::Row, i: usize) -> rusqlite::Result<u64> {
    address_of(r, i)?.ok_or(rusqlite::Error::InvalidQuery)
}

impl Bundle {
    fn columns(&self, table: &str) -> Vec<String> {
        let Ok(mut st) = self.db.prepare(&format!("PRAGMA table_info({table})")) else {
            return Vec::new();
        };
        st.query_map([], |r| r.get::<_, String>(1))
            .map(|rows| rows.filter_map(Result::ok).collect())
            .unwrap_or_default()
    }

    /// Every finding with its provenance, in bundle order.
    pub fn findings(&self) -> Result<Vec<Finding>, String> {
        let fcols = self.columns("findings");
        let pcols = self.columns("provenance");
        let f = |c: &str| {
            if fcols.iter().any(|x| x == c) {
                format!("f.{c}")
            } else {
                "NULL".to_string()
            }
        };
        let p = |c: &str| {
            if pcols.iter().any(|x| x == c) {
                format!("p.{c}")
            } else {
                "NULL".to_string()
            }
        };
        let sql = format!(
            "SELECT f.id, f.finder, f.source, f.row_number, f.physical_address, {}, f.file_offset, f.range_index, \
             f.kind, f.value, f.fields, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} \
             FROM findings f LEFT JOIN provenance p ON p.finding_id = f.id ORDER BY f.id",
            f("virtual_address"),
            p("memory_label"),
            p("page_class"),
            p("page_detail"),
            p("pid"),
            p("process"),
            p("app_role"),
            p("app"),
            p("temporary"),
            p("basis"),
            p("verdict"),
            p("verdict_why"),
            p("readings"),
            p("unreadable_why"),
            p("verdict_signs"),
        );
        let mut st = self.db.prepare(&sql).map_err(|e| e.to_string())?;
        let s = |r: &rusqlite::Row, i: usize| -> rusqlite::Result<String> {
            Ok(r.get::<_, Option<String>>(i)?.unwrap_or_default())
        };
        let rows = st
            .query_map([], |r| {
                Ok(Finding {
                    id: r.get(0)?,
                    finder: s(r, 1)?,
                    source: s(r, 2)?,
                    row_number: r.get::<_, Option<i64>>(3)?.unwrap_or_default(),
                    physical_address: address_of(r, 4)?,
                    virtual_address: address_of(r, 5)?,
                    file_offset: address_of(r, 6)?,
                    range_index: r.get(7)?,
                    kind: s(r, 8)?,
                    value: s(r, 9)?,
                    fields: s(r, 10)?,
                    memory_label: s(r, 11)?,
                    page_class: s(r, 12)?,
                    page_detail: s(r, 13)?,
                    pid: r.get(14)?,
                    process: s(r, 15)?,
                    app_role: s(r, 16)?,
                    app: s(r, 17)?,
                    temporary: s(r, 18)?,
                    basis: s(r, 19)?,
                    verdict: s(r, 20)?,
                    verdict_why: s(r, 21)?,
                    readings: s(r, 22)?,
                    unreadable_why: s(r, 23)?,
                    verdict_signs: s(r, 24)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn processes(&self) -> Vec<Process> {
        let cols = self.columns("processes");
        let per_process = cols.iter().any(|c| c == "parent_chain");
        let c = |name: &str| {
            if cols.iter().any(|x| x == name) {
                name.to_string()
            } else {
                "NULL".to_string()
            }
        };
        let sql = format!(
            "SELECT pid, ppid, name, uid, state, threads, kernel_thread, source, {}, {}, {}, {}, {}, {}, {} \
             FROM processes ORDER BY pid",
            c("parent_chain"),
            c("exe_path"),
            c("start_seconds"),
            c("age_seconds"),
            c("uptime_basis"),
            c("package_guess"),
            c("open_file_count"),
        );
        let Ok(mut st) = self.db.prepare(&sql) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(Process {
                pid: r.get(0)?,
                ppid: r.get(1)?,
                name: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                uid: r.get(3)?,
                state: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                threads: r.get(5)?,
                kernel_thread: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                source: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                per_process,
                parent_chain: text_of(r, 8)?,
                exe_path: text_of(r, 9)?,
                start_seconds: real_of(r, 10)?,
                age_seconds: real_of(r, 11)?,
                uptime_basis: text_of(r, 12)?,
                package_guess: text_of(r, 13)?,
                open_file_count: integer_of(r, 14)?,
            })
        })
        .map(|rows| self.kept("processes", rows))
        .unwrap_or_default()
    }

    /// Every open file, by PID and descriptor; empty for a bundle made before format 7.
    pub fn open_files(&self) -> Vec<OpenFile> {
        let Ok(mut st) = self
            .db
            .prepare("SELECT pid, fd, kind, name FROM open_files ORDER BY pid, fd")
        else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(OpenFile {
                pid: integer_of(r, 0)?,
                fd: integer_of(r, 1)?,
                kind: text_of(r, 2)?,
                name: text_of(r, 3)?,
            })
        })
        .map(|rows| self.kept("open_files", rows))
        .unwrap_or_default()
    }

    /// The hidden process check's rows; empty for a bundle made before format 7 or without the check.
    pub fn hidden_process_rows(&self) -> Vec<HiddenProcessRow> {
        let Ok(mut st) = self.db.prepare(
            "SELECT pid, kind, indicator, comm, detail, timing FROM hidden_process_rows ORDER BY rowid",
        ) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(HiddenProcessRow {
                pid: integer_of(r, 0)?,
                kind: text_of(r, 1)?,
                indicator: text_of(r, 2)?,
                comm: text_of(r, 3)?,
                detail: text_of(r, 4)?,
                timing: text_of(r, 5)?,
            })
        })
        .map(|rows| self.kept("hidden_process_rows", rows))
        .unwrap_or_default()
    }

    /// The kernel checks; empty for a bundle made before format 5 or without kernel-checks.json.
    /// A format 5 bundle has no address columns, so its rows have no address.
    pub fn kernel_checks(&self) -> Vec<KernelCheck> {
        let with_address = self.db.prepare(
            "SELECT check_name, state, detail, indicators, source, address, address_what \
             FROM kernel_checks ORDER BY rowid",
        );
        let (mut st, addressed) = match with_address {
            Ok(st) => (st, true),
            Err(_) => match self.db.prepare(
                "SELECT check_name, state, detail, indicators, source FROM kernel_checks ORDER BY rowid",
            ) {
                Ok(st) => (st, false),
                Err(_) => return Vec::new(),
            },
        };
        st.query_map([], |r| {
            Ok(KernelCheck {
                check: text_of(r, 0)?,
                state: text_of(r, 1)?,
                detail: text_of(r, 2)?,
                // A value that is not an integer is unknown, not a dropped row.
                indicators: integer_of(r, 3)?,
                source: text_of(r, 4)?,
                address: if addressed {
                    parse_address(&text_of(r, 5)?)
                } else {
                    None
                },
                address_what: if addressed {
                    text_of(r, 6)?
                } else {
                    String::new()
                },
            })
        })
        .map(|rows| self.kept("kernel_checks", rows))
        .unwrap_or_default()
    }

    /// The kernel text comparison's rows, possible inline hooks first, then in the order the Python tool
    /// wrote them; empty for a bundle made before format 6 or without kernel-text-differences.csv.
    pub fn kernel_text_rows(&self) -> Vec<KernelTextRow> {
        // change_shape is a format 8 column; an older bundle reads it as empty.
        let shape = if self
            .columns("kernel_text_rows")
            .iter()
            .any(|c| c == "change_shape")
        {
            "change_shape"
        } else {
            "NULL"
        };
        let sql = format!(
            "SELECT region, address, physical_address, length, symbol, symbol_offset, at_function_start, \
             result, kind, mechanism_note, clean_hex, predicted_hex, ram_hex, ram_sha256, hook_shape, \
             hook_target, hook_target_class, page_table_copy_differs, source, {shape} FROM kernel_text_rows \
             ORDER BY (result = 'possible inline hook') DESC, rowid"
        );
        let Ok(mut st) = self.db.prepare(&sql) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(KernelTextRow {
                region: text_of(r, 0)?,
                address: parse_address(&text_of(r, 1)?),
                physical_address: match integer_of(r, 2)? {
                    Some(n) => u64::try_from(n).ok(),
                    None => address_of(r, 2)?,
                },
                length: integer_of(r, 3)?,
                symbol: text_of(r, 4)?,
                symbol_offset: integer_of(r, 5)?,
                at_function_start: text_of(r, 6)?,
                result: text_of(r, 7)?,
                kind: text_of(r, 8)?,
                mechanism_note: text_of(r, 9)?,
                clean_hex: text_of(r, 10)?,
                predicted_hex: text_of(r, 11)?,
                ram_hex: text_of(r, 12)?,
                ram_sha256: text_of(r, 13)?,
                hook_shape: text_of(r, 14)?,
                hook_target: parse_address(&text_of(r, 15)?),
                hook_target_class: text_of(r, 16)?,
                page_table_copy_differs: text_of(r, 17)?,
                source: text_of(r, 18)?,
                change_shape: text_of(r, 19)?,
            })
        })
        .map(|rows| self.kept("kernel_text_rows", rows))
        .unwrap_or_default()
    }

    /// The changed code pages with their bytes; empty for a bundle made before format 10 (it has no
    /// such table) and for a run with none.
    pub fn code_pages(&self) -> Vec<CodePageRow> {
        let Ok(mut st) = self.db.prepare(
            "SELECT pid, process, file, file_offset, address, state, explanation, zygote, arch, window_offset, \
             before_source, before_hex, after_hex, source FROM code_pages ORDER BY rowid",
        ) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(CodePageRow {
                pid: integer_of(r, 0)?,
                process: text_of(r, 1)?,
                file: text_of(r, 2)?,
                file_offset: integer_of(r, 3)?,
                address: parse_address(&text_of(r, 4)?),
                state: text_of(r, 5)?,
                explanation: text_of(r, 6)?,
                zygote: text_of(r, 7)?,
                arch: text_of(r, 8)?,
                window_offset: integer_of(r, 9)?,
                before_source: text_of(r, 10)?,
                before_hex: text_of(r, 11)?,
                after_hex: text_of(r, 12)?,
                source: text_of(r, 13)?,
            })
        })
        .map(|rows| self.kept("code_pages", rows))
        .unwrap_or_default()
    }

    /// The kernel page-permission rows in the file's order; empty for a bundle made before format 11
    /// (it has no such table) and for a run without the check.
    pub fn kernel_page_permissions(&self) -> Vec<PagePermRow> {
        let Ok(mut st) = self.db.prepare(
            "SELECT result, virtual_start, virtual_end, physical_address, bytes, mappings, level, \
             writable, executable, section, expected, ram_map_class, reason, source \
             FROM kernel_page_permissions ORDER BY rowid",
        ) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(PagePermRow {
                result: text_of(r, 0)?,
                virtual_start: parse_address(&text_of(r, 1)?),
                virtual_end: parse_address(&text_of(r, 2)?),
                physical_address: parse_address(&text_of(r, 3)?),
                bytes: integer_of(r, 4)?,
                mappings: integer_of(r, 5)?,
                level: integer_of(r, 6)?,
                writable: text_of(r, 7)?,
                executable: text_of(r, 8)?,
                section: text_of(r, 9)?,
                expected: text_of(r, 10)?,
                ram_map_class: text_of(r, 11)?,
                reason: text_of(r, 12)?,
                source: text_of(r, 13)?,
            })
        })
        .map(|rows| self.kept("kernel_page_permissions", rows))
        .unwrap_or_default()
    }

    /// The process indicators; empty for a bundle made before format 4.
    pub fn process_indicators(&self) -> Vec<ProcessIndicator> {
        let Ok(mut st) = self.db.prepare(
            "SELECT pid, name, rule, kind, strength, what FROM process_indicators ORDER BY rowid",
        ) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(ProcessIndicator {
                pid: r.get(0)?,
                name: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                rule: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                kind: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                strength: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                what: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
            })
        })
        .map(|rows| self.kept("process_indicators", rows))
        .unwrap_or_default()
    }

    /// The indicator file hits; empty for a bundle made before format 9 (it has no such table) and for a
    /// run with no indicator file. The bundle's meta row `indicator_state` tells these apart.
    pub fn indicator_matches(&self) -> Vec<IndicatorMatch> {
        let Ok(mut st) = self.db.prepare(
            "SELECT pid, process, kind, value, basis, where_found, matched_text, strength, note, collections, \
             listed, indicator_file, origin, region, virtual_address, wording \
             FROM indicator_matches ORDER BY pid, kind, value, virtual_address, rowid",
        ) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(IndicatorMatch {
                pid: integer_of(r, 0)?,
                process: text_of(r, 1)?,
                kind: text_of(r, 2)?,
                value: text_of(r, 3)?,
                basis: text_of(r, 4)?,
                where_found: text_of(r, 5)?,
                matched_text: text_of(r, 6)?,
                strength: text_of(r, 7)?,
                note: text_of(r, 8)?,
                collections: text_of(r, 9)?,
                listed: text_of(r, 10)?,
                indicator_file: text_of(r, 11)?,
                origin: text_of(r, 12)?,
                region: text_of(r, 13)?,
                virtual_address: text_of(r, 14)?,
                wording: text_of(r, 15)?,
            })
        })
        .map(|rows| self.kept("indicator_matches", rows))
        .unwrap_or_default()
    }

    pub fn regions(&self) -> Vec<Region> {
        let Ok(mut st) =
            self.db.prepare("SELECT pid, process, start, end, permissions, name, source FROM regions ORDER BY pid, start")
        else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(Region {
                pid: r.get(0)?,
                process: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                start: address_of(r, 2)?,
                end: address_of(r, 3)?,
                permissions: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                name: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                source: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
            })
        })
        .map(|rows| self.kept("regions", rows))
        .unwrap_or_default()
    }

    pub fn page_runs(&self) -> Vec<PageRun> {
        let Ok(mut st) = self.db.prepare(
            "SELECT first_physical_address, end_physical_address, class, detail, memory_label, pages FROM pages \
             ORDER BY first_physical_address",
        ) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(PageRun {
                first: address_needed(r, 0)?,
                end: address_needed(r, 1)?,
                class: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                detail: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                memory_label: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                pages: r.get::<_, Option<i64>>(5)?.unwrap_or(0).max(0) as u64,
            })
        })
        .map(|rows| self.kept("pages", rows))
        .unwrap_or_default()
    }

    pub fn sources(&self) -> Vec<Source> {
        let Ok(mut st) = self
            .db
            .prepare("SELECT path, kind, sha256, rows FROM sources ORDER BY path")
        else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(Source {
                path: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                kind: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                sha256: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                rows: r.get(3)?,
            })
        })
        .map(|rows| self.kept("sources", rows))
        .unwrap_or_default()
    }

    /// The phone's storage records (format /3 with a phone run); empty otherwise.
    pub fn phone_records(&self) -> Vec<PhoneRecord> {
        let Ok(mut st) = self.db.prepare(
            "SELECT id, artefact, app, category, phone_path, source, row_number, time_utc, summary, fields, \
             sensitive FROM phone_records ORDER BY id",
        ) else {
            return Vec::new();
        };
        let s = |r: &rusqlite::Row, i: usize| -> rusqlite::Result<String> {
            Ok(r.get::<_, Option<String>>(i)?.unwrap_or_default())
        };
        st.query_map([], |r| {
            Ok(PhoneRecord {
                id: r.get(0)?,
                artefact: s(r, 1)?,
                app: s(r, 2)?,
                category: s(r, 3)?,
                phone_path: s(r, 4)?,
                source: s(r, 5)?,
                row_number: s(r, 6)?,
                time_utc: s(r, 7)?,
                summary: s(r, 8)?,
                fields: s(r, 9)?,
                sensitive: s(r, 10)?,
            })
        })
        .map(|rows| self.kept("phone_records", rows))
        .unwrap_or_default()
    }

    /// The files taken from the phone capture, with their hashes; empty without a phone run.
    pub fn phone_files(&self) -> Vec<PhoneFile> {
        let Ok(mut st) = self.db.prepare(
            "SELECT artefact, phone_path, bytes, modified_utc, uid, sha256, saved_as FROM phone_files \
             ORDER BY phone_path",
        ) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(PhoneFile {
                artefact: r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                phone_path: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                bytes: r.get(2)?,
                modified_utc: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                uid: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                sha256: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                saved_as: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
            })
        })
        .map(|rows| self.kept("phone_files", rows))
        .unwrap_or_default()
    }

    /// The pictures carved from memory (format /12), in address order; empty for an older bundle (it has
    /// no such table) and for a run without carving.
    pub fn carved_pictures(&self) -> Vec<CarvedPicture> {
        let Ok(mut st) = self.db.prepare(
            "SELECT address, file_offset, kind, status, size, sha256, saved_as, file_check, source \
             FROM carved_pictures ORDER BY address, rowid",
        ) else {
            return Vec::new();
        };
        st.query_map([], |r| {
            Ok(CarvedPicture {
                address: integer_of(r, 0)?.map(|a| a as u64),
                file_offset: integer_of(r, 1)?,
                kind: text_of(r, 2)?,
                status: text_of(r, 3)?,
                size: integer_of(r, 4)?,
                sha256: text_of(r, 5)?,
                saved_as: text_of(r, 6)?,
                file_check: text_of(r, 7)?,
                source: text_of(r, 8)?,
            })
        })
        .map(|rows| self.kept("carved_pictures", rows))
        .unwrap_or_default()
    }

    /// Values linked between RAM and storage (see `combine`); empty without a phone run.
    pub fn links(&self) -> Vec<LinkRow> {
        let Ok(mut st) = self.db.prepare(
            "SELECT id, kind, label, value, status, how, ram_count, phone_count, finding_ids, phone_record_ids \
             FROM links ORDER BY id",
        ) else {
            return Vec::new();
        };
        let ids = |text: String| -> Vec<i64> {
            text.split(',')
                .filter_map(|x| x.trim().parse().ok())
                .collect()
        };
        st.query_map([], |r| {
            Ok(LinkRow {
                id: r.get(0)?,
                kind: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                label: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                value: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                status: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                how: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                ram_count: r.get::<_, Option<i64>>(6)?.unwrap_or_default(),
                phone_count: r.get::<_, Option<i64>>(7)?.unwrap_or_default(),
                finding_ids: ids(r.get::<_, Option<String>>(8)?.unwrap_or_default()),
                phone_record_ids: ids(r.get::<_, Option<String>>(9)?.unwrap_or_default()),
            })
        })
        .map(|rows| self.kept("links", rows))
        .unwrap_or_default()
    }

    pub fn links_by_status(&self) -> Vec<(String, i64)> {
        self.counts("SELECT status, COUNT(*) FROM links GROUP BY status ORDER BY status")
    }
}

/// One record read from the phone's storage files by `phone-process`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PhoneRecord {
    pub id: i64,
    pub artefact: String,
    pub app: String,
    pub category: String,
    pub phone_path: String,
    pub source: String,
    pub row_number: String,
    pub time_utc: String,
    pub summary: String,
    /// The record's fields, as the JSON object the bundle stored.
    pub fields: String,
    /// A JSON list of field names that hold passwords or keys.
    pub sensitive: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct PhoneFile {
    pub artefact: String,
    pub phone_path: String,
    pub bytes: Option<i64>,
    pub modified_utc: String,
    pub uid: String,
    pub sha256: String,
    /// Where phone-process saved its copy, relative to the phone run folder (files.csv saved_as).
    pub saved_as: String,
}

/// One picture carved from memory (bundle format 12): a complete PNG or a structure-complete JPEG
/// from a carve.json of the run. `saved_as` is the saved file relative to the bundle's folder, empty
/// when it was missing or not saved; `file_check` says whether it still has the recorded SHA-256.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CarvedPicture {
    pub address: Option<u64>,
    pub file_offset: Option<i64>,
    pub kind: String,
    pub status: String,
    pub size: Option<i64>,
    pub sha256: String,
    pub saved_as: String,
    pub file_check: String,
    pub source: String,
}

/// One value found in RAM, on storage, or both.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinkRow {
    pub id: i64,
    pub kind: String,
    pub label: String,
    pub value: String,
    pub status: String,
    pub how: String,
    pub ram_count: i64,
    pub phone_count: i64,
    pub finding_ids: Vec<i64>,
    pub phone_record_ids: Vec<i64>,
}
