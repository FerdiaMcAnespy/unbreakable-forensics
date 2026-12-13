//! What the viewer does with the bundle's rows: categories, filters, sorting,
//! timestamps, conversations and CSV export. No user interface code here, so all
//! of it can be tested.

use crate::bundle::{Finding, Region};
use std::collections::{BTreeMap, HashMap};

/// The categories in the left-hand tree, in the order shown. Each finding goes in exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Typing,
    Clipboard,
    Logins,
    Sms,
    MessagingApps,
    SearchWeb,
    Location,
    WiFi,
    Bluetooth,
    CellTowers,
    Email,
    Camera,
    AppDatabases,
    AppMemory,
    PatternHits,
    Other,
}

pub const CATEGORIES: &[Category] = &[
    Category::Typing,
    Category::Clipboard,
    Category::Logins,
    Category::Sms,
    Category::MessagingApps,
    Category::SearchWeb,
    Category::Location,
    Category::WiFi,
    Category::Bluetooth,
    Category::CellTowers,
    Category::Email,
    Category::Camera,
    Category::AppDatabases,
    Category::AppMemory,
    Category::PatternHits,
    Category::Other,
];

impl Category {
    pub fn name(self) -> &'static str {
        match self {
            Category::Typing => "Keyboard and typing",
            Category::Clipboard => "Clipboard",
            Category::Logins => "Passwords, PINs and tokens",
            Category::Sms => "SMS messages",
            Category::MessagingApps => "Messaging apps",
            Category::SearchWeb => "Searches and web",
            Category::Location => "Locations",
            Category::WiFi => "Wi-Fi and networks",
            Category::Bluetooth => "Bluetooth devices",
            Category::CellTowers => "Cell towers",
            Category::Email => "Email addresses",
            Category::Camera => "Camera and photos",
            Category::AppDatabases => "App databases",
            Category::AppMemory => "Other app memory",
            Category::PatternHits => "Pattern hits",
            Category::Other => "Other",
        }
    }

    /// An RGB colour for the stripe beside the category, as in the reference tools.
    pub fn colour(self) -> [u8; 3] {
        match self {
            Category::Typing => [235, 120, 60],
            Category::Clipboard => [240, 180, 50],
            Category::Logins => [220, 60, 70],
            Category::Sms => [70, 160, 230],
            Category::MessagingApps => [60, 190, 120],
            Category::SearchWeb => [150, 110, 220],
            Category::Location => [230, 90, 160],
            Category::WiFi => [80, 200, 200],
            Category::Bluetooth => [70, 140, 240],
            Category::CellTowers => [240, 160, 40],
            Category::Email => [120, 150, 240],
            Category::Camera => [200, 200, 90],
            Category::AppDatabases => [170, 130, 90],
            Category::AppMemory => [140, 140, 150],
            Category::PatternHits => [110, 170, 90],
            Category::Other => [110, 110, 110],
        }
    }

    /// True for the categories that hold the temporary, memory-only kind of data the
    /// project is most interested in (typing, clipboard, logins).
    pub fn is_focus(self) -> bool {
        matches!(
            self,
            Category::Typing | Category::Clipboard | Category::Logins
        )
    }
}

pub fn category_of(f: &Finding) -> Category {
    let kind = f.kind.as_str();
    match f.finder.as_str() {
        "keyboard" => match kind {
            "clipboard" => Category::Clipboard,
            "password" | "username" | "pin" | "token" => Category::Logins,
            _ => Category::Typing,
        },
        "sms" => Category::Sms,
        "messaging" => Category::MessagingApps,
        "search" => Category::SearchWeb,
        "location" => Category::Location,
        "wifi" => Category::WiFi,
        "bluetooth" => Category::Bluetooth,
        "cell" => Category::CellTowers,
        "email" => Category::Email,
        "camera" => Category::Camera,
        "appdb" => Category::AppDatabases,
        "hits" => Category::PatternHits,
        "app-memory" => match f.app_role.as_str() {
            "keyboard" => Category::Typing,
            "browser" => Category::SearchWeb,
            "messaging" => Category::MessagingApps,
            _ => Category::AppMemory,
        },
        _ => Category::Other,
    }
}

/// The source CSV row as ordered (name, value) pairs. An unreadable row gives one pair.
pub fn fields_of(f: &Finding) -> Vec<(String, String)> {
    match serde_json::from_str::<serde_json::Value>(&f.fields) {
        Ok(serde_json::Value::Object(map)) => map
            .into_iter()
            .map(|(k, v)| {
                let text = match v {
                    serde_json::Value::String(s) => s,
                    serde_json::Value::Null => String::new(),
                    other => other.to_string(),
                };
                (k, text)
            })
            .collect(),
        _ if f.fields.is_empty() => Vec::new(),
        _ => vec![("fields".to_string(), f.fields.clone())],
    }
}

pub fn field(f: &Finding, name: &str) -> Option<String> {
    fields_of(f)
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
        .filter(|v| !v.is_empty())
}

/// How many bytes to highlight for a finding: the source row's `length` (the bytes the
/// finder matched) when it has one, else the value's length, at least one byte.
pub fn byte_length(f: &Finding) -> u64 {
    field(f, "length")
        .and_then(|l| l.parse::<u64>().ok())
        .unwrap_or(f.value.len() as u64)
        .max(1)
}

/// Where a finding's bytes are in the image file: through its physical address when the image holds it
/// (`offset_of` is the image's own mapping), else the file offset the finder recorded; with the byte length
/// to highlight. None when the row records neither.
pub fn raw_target(f: &Finding, offset_of: impl Fn(u64) -> Option<u64>) -> Option<(u64, u64)> {
    f.physical_address
        .and_then(offset_of)
        .or(f.file_offset)
        .map(|off| (off, byte_length(f)))
}

/// One "where to look" line for a finding: the owning process, its memory region and the region's backing
/// file, the physical page, and for a page-cache page the file the RAM map names. Unknown stays unknown.
pub fn where_to_look(f: &Finding, region: Option<&Region>) -> String {
    let mut parts = vec![match f.pid {
        Some(pid) => format!(
            "process {} (pid {pid})",
            if f.process.is_empty() {
                "unnamed"
            } else {
                &f.process
            }
        ),
        None => "no single owning process".to_string(),
    }];
    if let Some(r) = region {
        let span = match (r.start, r.end) {
            (Some(s), Some(e)) => format!("{s:#x}..{e:#x}"),
            _ => "bounds unknown".to_string(),
        };
        let backing = if r.name.starts_with('/') {
            format!(", backed by {}", r.name)
        } else if r.name.is_empty() {
            ", anonymous".to_string()
        } else {
            format!(" ({})", r.name)
        };
        parts.push(format!("region {} {span}{backing}", r.permissions));
    }
    parts.push(match f.physical_address {
        Some(pa) => format!("physical page {:#x}", pa & !0xfff),
        None => "physical page unknown".to_string(),
    });
    if f.memory_label == "page cache" {
        parts.push(if f.page_detail.is_empty() {
            "file cache: file not named in the RAM map".to_string()
        } else {
            format!("file cache: {}", f.page_detail)
        });
    }
    format!("Where to look: {}", parts.join("; "))
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Seconds since 1970 (UTC) for an ISO 8601 time such as `2026-11-01T12:30:00+01:00`.
/// A time with no offset is read as UTC. Anything else gives None, so nothing is guessed.
pub fn parse_iso(text: &str) -> Option<i64> {
    let t = text.trim();
    let b = t.as_bytes();
    // The slices below are taken at byte offsets, which only ASCII makes safe.
    if !t.is_ascii()
        || b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let n = |s: &str| s.parse::<i64>().ok();
    let (y, mo, d) = (n(&t[0..4])?, n(&t[5..7])?, n(&t[8..10])?);
    let (h, mi, s) = (n(&t[11..13])?, n(&t[14..16])?, n(&t[17..19])?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let mut rest = &t[19..];
    if let Some(r) = rest.strip_prefix('.') {
        let digits = r.bytes().take_while(u8::is_ascii_digit).count();
        rest = &r[digits..];
    }
    let offset = match rest {
        // " UTC" is how appdb.py writes its dates (2026-11-01 09:12:00 UTC).
        "" | "Z" | " UTC" => 0,
        _ => {
            let sign = match rest.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let r = rest[1..].replace(':', "");
            if r.len() != 4 {
                return None;
            }
            sign * (n(&r[0..2])? * 3600 + n(&r[2..4])? * 60)
        }
    };
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - offset)
}

pub fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn format_day(day: i64) -> String {
    let (y, m, d) = civil_from_days(day);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The time a finding's own source row records, in UTC seconds: an SMS PDU's `timestamp`, an
/// app database row's `date_utc`, or a location record's `time_utc`, the first that parses.
/// It is the time written in the record, not proof of when anything happened.
pub fn timestamp_of(f: &Finding) -> Option<i64> {
    ["timestamp", "date_utc", "time_utc"]
        .iter()
        .find_map(|k| field(f, k).and_then(|t| parse_iso(&t)))
}

/// Android system paths, library class names and SQLite schema text: present in almost
/// every capture and rarely what an examiner is after. Hidden only when asked; never deleted.
pub fn is_noise(f: &Finding) -> bool {
    let v = f.value.trim();
    let upper = v.get(..16).unwrap_or(v).to_ascii_uppercase();
    v.contains("/apex/com.android.")
        || v.starts_with("androidx.")
        || [
            "CREATE TABLE",
            "CREATE TRIGGER",
            "CREATE INDEX",
            "CREATE VIEW",
            "CREATE UNIQUE",
        ]
        .iter()
        .any(|k| upper.starts_with(k))
}

/// Collapse rows with the same category, kind, value, sender and record time into one, keeping `order`.
/// Returns the first row of each group and, for each, every row in the group.
pub fn group(rows: &[Row], order: &[usize]) -> (Vec<usize>, HashMap<usize, Vec<usize>>) {
    type Key<'a> = (Category, &'a str, &'a str, &'a str, Option<i64>);
    let mut head_of: HashMap<Key, usize> = HashMap::new();
    let mut heads = Vec::new();
    let mut members: HashMap<usize, Vec<usize>> = HashMap::new();
    for &i in order {
        let f = &rows[i].finding;
        // An empty value says nothing about the row (locations keep theirs in `fields`), so never merge on it.
        if f.value.is_empty() {
            heads.push(i);
            members.insert(i, vec![i]);
            continue;
        }
        let head = *head_of
            .entry((
                rows[i].category,
                f.kind.as_str(),
                f.value.as_str(),
                rows[i].sender.as_str(),
                rows[i].when,
            ))
            .or_insert_with(|| {
                heads.push(i);
                i
            });
        members.entry(head).or_default().push(i);
    }
    (heads, members)
}

/// A finding plus the things the table shows that are worked out from it.
#[derive(Debug, Clone)]
pub struct Row {
    pub finding: Finding,
    pub category: Category,
    pub when: Option<i64>,
    pub sender: String,
}

pub fn rows(findings: Vec<Finding>) -> Vec<Row> {
    findings
        .into_iter()
        .map(|f| {
            let category = category_of(&f);
            let when = timestamp_of(&f);
            let sender = field(&f, "sender").unwrap_or_default();
            Row {
                finding: f,
                category,
                when,
                sender,
            }
        })
        .collect()
}

/// The report's assessment sections (explain.py), in the order the viewer shows them. The last one holds
/// rows the report does not assess (pattern hits, app-memory values) and bundles made before 0.48.0.
pub const VERDICTS: [(&str, &str); 4] = [
    ("believable", "Believable"),
    ("uncertain", "Uncertain"),
    ("unlikely", "Unlikely"),
    ("", "Not assessed"),
];

pub const VERDICT_NOTE: &str = "Sorted by the report's fixed rules: where the bytes sit, whether the text \
reads as ordinary text and, for SMS, whether the time stamp and sender are ones phones use. Believable means \
every check agreed, not that the value is proven. Unlikely means at least one strong sign of a chance match, \
not that it is certainly false. Nothing is deleted.";

/// Plain-words lines for the Inspector: the value's mechanical readings, then why it does not read
/// as text. Empty for a bundle made before 0.51.0 or a value with nothing to say.
pub fn what_this_is(f: &Finding) -> Vec<String> {
    let mut out: Vec<String> = f
        .readings
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(str::to_string)
        .collect();
    if !f.unreadable_why.is_empty() {
        out.push(format!("Does not read as text: {}.", f.unreadable_why));
    }
    out
}

/// The Inspector's lines for every sign behind the verdict, for, against and neither, in the order the
/// report's rules gave them. A line whose effect this viewer does not know is shown as stored. Empty when
/// the row was not assessed or the bundle was made before 0.54.0.
pub fn assessment_signs(f: &Finding) -> Vec<String> {
    f.verdict_signs
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| match line.split_once(": ") {
            Some(("for", why)) => format!("For: {why}"),
            Some(("against", why)) => format!("Against: {why}"),
            Some(("neutral", why)) => format!("Neither: {why}"),
            _ => line.to_string(),
        })
        .collect()
}

/// Which of `VERDICTS` a row belongs to. A verdict this viewer does not know counts as not assessed.
pub fn verdict_index(f: &Finding) -> usize {
    VERDICTS
        .iter()
        .position(|(k, _)| !k.is_empty() && *k == f.verdict)
        .unwrap_or(VERDICTS.len() - 1)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Filter {
    pub categories: Vec<Category>,
    pub memory_labels: Vec<String>,
    pub temporary: Vec<String>,
    pub app: Option<String>,
    pub pid: Option<i64>,
    pub text: String,
    pub day: Option<i64>,
    pub sender: Option<String>,
    pub tagged_only: bool,
    pub hide_noise: bool,
    /// One section of `VERDICTS`, or every section.
    pub verdict: Option<usize>,
    /// Only rows the automatic rules suggest as key evidence (from 1.0.0).
    pub suggested_only: bool,
    /// Only rows the examiner gave this label (from 1.0.0).
    pub tag_label: Option<String>,
}

impl Filter {
    pub fn is_empty(&self) -> bool {
        *self == Filter::default()
    }

    /// The two tag filters, which need the row's examiner tag and whether the rules suggest it.
    pub fn passes_tags(&self, tag: Option<&crate::tags::Tag>, suggested: bool) -> bool {
        if self.suggested_only && !suggested {
            return false;
        }
        match &self.tag_label {
            Some(label) => tag.is_some_and(|t| t.label == *label),
            None => true,
        }
    }

    pub fn matches(&self, r: &Row, tagged: bool) -> bool {
        let f = &r.finding;
        if !self.categories.is_empty() && !self.categories.contains(&r.category) {
            return false;
        }
        if !self.memory_labels.is_empty() && !self.memory_labels.contains(&f.memory_label) {
            return false;
        }
        if !self.temporary.is_empty() && !self.temporary.contains(&f.temporary) {
            return false;
        }
        if let Some(app) = &self.app {
            if app_name(f) != *app {
                return false;
            }
        }
        if self.pid.is_some() && f.pid != self.pid {
            return false;
        }
        if let Some(day) = self.day {
            if r.when.map(|w| w.div_euclid(86400)) != Some(day) {
                return false;
            }
        }
        if let Some(s) = &self.sender {
            if r.category != Category::Sms || r.sender != *s {
                return false;
            }
        }
        if self.tagged_only && !tagged {
            return false;
        }
        if self.hide_noise && is_noise(f) {
            return false;
        }
        if self.verdict.is_some_and(|v| v != verdict_index(f)) {
            return false;
        }
        if !self.text.is_empty() {
            let needle = self.text.to_lowercase();
            let hay = [
                &f.value, &f.kind, &f.finder, &f.process, &f.app, &f.fields, &r.sender,
            ];
            if !hay.iter().any(|h| h.to_lowercase().contains(&needle)) {
                return false;
            }
        }
        true
    }

    /// A one-line description written into exported CSV files.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if !self.categories.is_empty() {
            let names: Vec<_> = self.categories.iter().map(|c| c.name()).collect();
            parts.push(format!("category in [{}]", names.join("; ")));
        }
        if !self.memory_labels.is_empty() {
            parts.push(format!(
                "memory label in [{}]",
                self.memory_labels.join("; ")
            ));
        }
        if !self.temporary.is_empty() {
            parts.push(format!("temporary in [{}]", self.temporary.join("; ")));
        }
        if let Some(a) = &self.app {
            parts.push(format!("app = {a}"));
        }
        if let Some(p) = self.pid {
            parts.push(format!("pid = {p}"));
        }
        if let Some(d) = self.day {
            parts.push(format!("day = {}", format_day(d)));
        }
        if let Some(s) = &self.sender {
            parts.push(format!("sender = {s}"));
        }
        if self.tagged_only {
            parts.push("tagged only".into());
        }
        if self.hide_noise {
            parts.push("OS and schema noise hidden".into());
        }
        if let Some((_, name)) = self.verdict.and_then(|v| VERDICTS.get(v)) {
            parts.push(format!("assessment = {name}"));
        }
        if !self.text.is_empty() {
            parts.push(format!("text contains {:?}", self.text));
        }
        if parts.is_empty() {
            "none".into()
        } else {
            parts.join(", ")
        }
    }
}

/// The app name shown for a finding: the bundle's app name, else its process, else nothing.
pub fn app_name(f: &Finding) -> String {
    if !f.app.is_empty() {
        f.app.clone()
    } else {
        f.process.clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Id,
    Category,
    Kind,
    Value,
    Time,
    Physical,
    Virtual,
    Label,
    Temporary,
    Pid,
    App,
    Source,
}

pub const COLUMNS: &[Column] = &[
    Column::Id,
    Column::Category,
    Column::Kind,
    Column::Value,
    Column::Time,
    Column::Physical,
    Column::Virtual,
    Column::Label,
    Column::Temporary,
    Column::Pid,
    Column::App,
    Column::Source,
];

impl Column {
    pub fn name(self) -> &'static str {
        match self {
            Column::Id => "#",
            Column::Category => "Category",
            Column::Kind => "Kind",
            Column::Value => "Value",
            Column::Time => "Time (UTC)",
            Column::Physical => "Physical address",
            Column::Virtual => "Virtual address",
            Column::Label => "Memory",
            Column::Temporary => "Temporary",
            Column::Pid => "PID",
            Column::App => "App or process",
            Column::Source => "Found in",
        }
    }

    pub fn text(self, r: &Row) -> String {
        let f = &r.finding;
        let hex = |v: Option<u64>| v.map(|n| format!("{n:#x}")).unwrap_or_default();
        match self {
            Column::Id => f.id.to_string(),
            Column::Category => r.category.name().to_string(),
            Column::Kind => f.kind.clone(),
            Column::Value => f.value.clone(),
            Column::Time => r.when.map(format_utc).unwrap_or_default(),
            Column::Physical => hex(f.physical_address),
            Column::Virtual => hex(f.virtual_address),
            Column::Label => f.memory_label.clone(),
            Column::Temporary => f.temporary.clone(),
            Column::Pid => f.pid.map(|p| p.to_string()).unwrap_or_default(),
            Column::App => app_name(f),
            Column::Source => format!("{} row {}", f.source, f.row_number),
        }
    }
}

/// Sort row indices by a column. Numbers sort as numbers and empty values go last.
pub fn sort(rows: &[Row], order: &mut [usize], column: Column, ascending: bool) {
    use std::cmp::Ordering;
    let key_num = |r: &Row| -> Option<i128> {
        let f = &r.finding;
        match column {
            Column::Id => Some(f.id as i128),
            Column::Time => r.when.map(|w| w as i128),
            Column::Physical => f.physical_address.map(|v| v as i128),
            Column::Virtual => f.virtual_address.map(|v| v as i128),
            Column::Pid => f.pid.map(|v| v as i128),
            Column::Category => Some(r.category as i128),
            _ => None,
        }
    };
    let numeric = matches!(
        column,
        Column::Id
            | Column::Time
            | Column::Physical
            | Column::Virtual
            | Column::Pid
            | Column::Category
    );
    order.sort_by(|&a, &b| {
        let (ra, rb) = (&rows[a], &rows[b]);
        let ord = if numeric {
            match (key_num(ra), key_num(rb)) {
                (Some(x), Some(y)) => {
                    if ascending {
                        x.cmp(&y)
                    } else {
                        y.cmp(&x)
                    }
                }
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            }
        } else {
            let (x, y) = (
                column.text(ra).to_lowercase(),
                column.text(rb).to_lowercase(),
            );
            match (x.is_empty(), y.is_empty()) {
                (false, true) => Ordering::Less,
                (true, false) => Ordering::Greater,
                _ => {
                    if ascending {
                        x.cmp(&y)
                    } else {
                        y.cmp(&x)
                    }
                }
            }
        };
        ord.then(ra.finding.id.cmp(&rb.finding.id))
    });
}

/// Counts for the left-hand tree.
pub fn count_by<K: Ord, F: Fn(&Row) -> K>(rows: &[Row], key: F) -> BTreeMap<K, usize> {
    let mut out = BTreeMap::new();
    for r in rows {
        *out.entry(key(r)).or_insert(0) += 1;
    }
    out
}

/// The other party's number for the Messages view: the sender of a received SMS PDU, or the
/// `party` of an app database SMS row (its sender if received, its recipient if sent).
/// None for anything that is not an SMS.
pub fn party_of(r: &Row) -> Option<String> {
    if r.category == Category::Sms {
        return Some(r.sender.clone());
    }
    if r.finding.finder == "appdb" && r.finding.kind == "sms-row" {
        return Some(field(&r.finding, "party").unwrap_or_default());
    }
    None
}

/// The service-centre number an SMS PDU row carries (its `smsc` column), with the basis the finder
/// gave for it in brackets when it has one; an empty field gives the basis alone ("inferred (empty
/// field)"). The service centre is the network relay, never the sender or recipient, so it is shown on
/// its own. None for anything that is not an SMS PDU, or one with no service-centre information.
pub fn service_centre(r: &Row) -> Option<String> {
    if r.category != Category::Sms {
        return None;
    }
    match (field(&r.finding, "smsc"), field(&r.finding, "smsc_basis")) {
        (Some(number), Some(basis)) => Some(format!("{number} ({basis})")),
        (Some(number), None) => Some(number),
        (None, basis) => basis,
    }
}

/// SMS PDUs and app database SMS rows grouped by the other party's number, each conversation
/// in time order (undated last).
pub fn conversations(rows: &[Row]) -> Vec<(String, Vec<usize>)> {
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, r) in rows.iter().enumerate() {
        if let Some(party) = party_of(r) {
            groups.entry(party).or_default().push(i);
        }
    }
    let mut out: Vec<(String, Vec<usize>)> = groups.into_iter().collect();
    for (_, list) in &mut out {
        list.sort_by_key(|&i| (rows[i].when.is_none(), rows[i].when, rows[i].finding.id));
    }
    out.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    out
}

/// Dated findings counted per UTC day: (day number, count), in day order.
pub fn per_day(rows: &[Row]) -> Vec<(i64, usize)> {
    let mut out: BTreeMap<i64, usize> = BTreeMap::new();
    for when in rows.iter().filter_map(|r| r.when) {
        *out.entry(when.div_euclid(86400)).or_insert(0) += 1;
    }
    out.into_iter().collect()
}

/// The Overview's lines for candidate files found in more than one folder of the run (bundle meta
/// `repeated_candidate_files`, a JSON object from file name to folders, from 0.61.0). Empty when the
/// bundle records none. A value that is not that JSON is shown as stored rather than hidden.
pub fn repeated_files_lines(meta: &BTreeMap<String, String>) -> Vec<String> {
    let Some(text) = meta
        .get("repeated_candidate_files")
        .filter(|t| !t.trim().is_empty())
    else {
        return Vec::new();
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(text) else {
        return vec![format!("Recorded as: {text}")];
    };
    let mut out = Vec::new();
    for (name, value) in &map {
        // Two or more folder names, as the Python tool writes; anything else is shown as stored.
        let folders: Option<Vec<&str>> = value
            .as_array()
            .and_then(|list| list.iter().map(|f| f.as_str()).collect());
        match folders {
            Some(folders) if folders.len() >= 2 => out.push(format!(
                "{name} is in {} folders: {}",
                folders.len(),
                folders.join(" | ")
            )),
            _ => out.push(format!("{name}: recorded as {value}")),
        }
    }
    out
}

/// The Overview's "Read this first" lines (bundle meta `read_first`, a JSON list of sentences from the RAM
/// map's run status). `None` when the bundle has no such key (no RAM map, or one written before the record
/// existed), so an older bundle is not shown as clear; an empty list gives the one "nothing limits" line.
pub fn read_first_lines(meta: &BTreeMap<String, String>) -> Option<Vec<String>> {
    let text = meta.get("read_first")?;
    let lines: Vec<String> = match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| item.to_string())
            })
            .collect(),
        _ => {
            return Some(vec![format!(
                "The run status could not be read (recorded as {text:?})."
            )])
        }
    };
    Some(if lines.is_empty() {
        vec!["Nothing in this run's own records limits its results beyond the notes in each section.".to_string()]
    } else {
        lines
    })
}

/// The Overview's banner for an emulator capture (bundle meta `capture_kind` = "emulator", with
/// `host_data_notice`, `clipboard_hidden` and `host_data_hidden`: JSON objects from finder to the
/// clipboard rows and the rows that looked like PC data that the bundle left out). Empty for a phone
/// or an unknown capture. The hidden rows are not in the bundle at all.
pub fn host_guard_lines(meta: &BTreeMap<String, String>) -> Vec<String> {
    if meta.get("capture_kind").map(String::as_str) != Some("emulator") {
        return Vec::new();
    }
    let mut out = vec![meta.get("host_data_notice").cloned().unwrap_or_else(|| {
        "This is an emulator capture. Results that look like PC data are hidden.".to_string()
    })];
    if let Some(basis) = meta.get("capture_kind_basis").filter(|b| !b.is_empty()) {
        out.push(format!(
            "Why this is treated as an emulator capture: {basis}."
        ));
    }
    let before = out.len();
    hidden_count_lines(
        meta,
        "clipboard_hidden",
        "clipboard result hidden: on an emulator it may be text copied on the PC",
        "clipboard results hidden: on an emulator they may be text copied on the PC",
        &mut out,
    );
    hidden_count_lines(
        meta,
        "host_data_hidden",
        "result hidden: it may hold data from the PC the emulator ran on",
        "results hidden: they may hold data from the PC the emulator ran on",
        &mut out,
    );
    if out.len() == before {
        out.push(
            "No result was clipboard content or looked like PC data, so nothing was hidden."
                .to_string(),
        );
    }
    out
}

/// One line per finder from a meta JSON object of counts; a value this viewer cannot read is shown
/// as stored. Nothing for an empty or missing object.
fn hidden_count_lines(
    meta: &BTreeMap<String, String>,
    key: &str,
    one: &str,
    many: &str,
    out: &mut Vec<String>,
) {
    let text = meta.get(key).cloned().unwrap_or_default();
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(serde_json::Value::Object(map)) => {
            for (finder, count) in &map {
                match count.as_u64() {
                    Some(0) => {}
                    Some(1) => out.push(format!("{finder}: 1 {one}")),
                    Some(n) => out.push(format!("{finder}: {n} {many}")),
                    None => out.push(format!("{finder}: recorded as {count}")),
                }
            }
        }
        _ if text.is_empty() => {}
        _ => out.push(format!("{key} recorded as: {text}")),
    }
}

/// One automatic tag: a fixed rule's name and why it applies to this row. These are suggestions for
/// the examiner, not findings of fact; nothing is tagged until the examiner accepts.
#[derive(Debug, Clone, PartialEq)]
pub struct AutoTag {
    pub name: &'static str,
    pub why: &'static str,
}

/// A value as compared across finders: trimmed and lower case; None when shorter than six
/// characters, since short values (a four-digit PIN, a word) turn up everywhere by chance.
fn comparable(value: &str) -> Option<String> {
    let v = value.trim().to_lowercase();
    (v.chars().count() >= 6).then_some(v)
}

/// Values that two different finders found in two different places, compared case-blind. Two
/// finders matching the same bytes at the same physical address are one copy, not two. A row with
/// no address counts as a different place, because nothing shows it is the same one.
pub fn corroborated(rows: &[Row]) -> std::collections::HashSet<String> {
    let mut seen: HashMap<String, Vec<(&str, Option<u64>)>> = HashMap::new();
    for r in rows {
        if let Some(v) = comparable(&r.finding.value) {
            seen.entry(v)
                .or_default()
                .push((r.finding.finder.as_str(), r.finding.physical_address));
        }
    }
    seen.into_iter()
        .filter(|(_, places)| {
            places.iter().enumerate().any(|(i, a)| {
                places[i + 1..]
                    .iter()
                    .any(|b| a.0 != b.0 && (a.1.is_none() || a.1 != b.1))
            })
        })
        .map(|(v, _)| v)
        .collect()
}

fn is_message(r: &Row) -> bool {
    r.category == Category::Sms || (r.finding.finder == "appdb" && r.finding.kind == "sms-row")
}

/// The automatic tags for one row, by fixed rules, in a fixed order.
pub fn auto_tags(r: &Row, corroborated: &std::collections::HashSet<String>) -> Vec<AutoTag> {
    let f = &r.finding;
    let mut out = Vec::new();
    if is_message(r) {
        out.push(AutoTag {
            name: "Message",
            why: "an SMS PDU or a row of Android's SMS table",
        });
    }
    if r.category == Category::Logins {
        out.push(AutoTag {
            name: "Login or secret",
            why: "a password, PIN, token or user-name field",
        });
    }
    if r.category == Category::Location {
        out.push(AutoTag {
            name: "Place",
            why: "a position record",
        });
    }
    if !is_message(r)
        && f.readings
            .lines()
            .any(|l| l.starts_with("phone number") || l.starts_with("email address"))
    {
        out.push(AutoTag {
            name: "Contact identifier",
            why: "its reading is a phone number or email address",
        });
    }
    if comparable(&f.value).is_some_and(|v| corroborated.contains(&v)) {
        out.push(AutoTag {
            name: "Seen by more than one finder",
            why: "another finder found the same value at a different address; it may still be a copy of the same data",
        });
    }
    if f.verdict == "believable" {
        out.push(AutoTag {
            name: "Believable",
            why: "the report's rules found every sign in favour",
        });
    }
    out
}

/// Whether the rules suggest the row as key evidence: a believable message, login or place, or one
/// of those (or a contact identifier) that another finder found too and that is not unlikely.
pub fn is_suggested(r: &Row, corroborated: &std::collections::HashSet<String>) -> bool {
    let tags = auto_tags(r, corroborated);
    let has = |n: &str| tags.iter().any(|t| t.name == n);
    let kind = has("Message") || has("Login or secret") || has("Place");
    (kind && has("Believable"))
        || ((kind || has("Contact identifier"))
            && has("Seen by more than one finder")
            && r.finding.verdict != "unlikely")
}

/// The Messages and Timeline views' groupings, built once per set of rows rather than on every
/// frame. They depend only on the rows, not on the Findings filters, so a filter change keeps them.
#[derive(Debug, Default)]
pub struct ViewCache {
    conversations: std::sync::Arc<Vec<(String, Vec<usize>)>>,
    per_day: std::sync::Arc<Vec<(i64, usize)>>,
    corroborated: std::sync::Arc<std::collections::HashSet<String>>,
    built: bool,
    builds: usize,
}

impl ViewCache {
    /// Mark the cache out of date; call when the rows are replaced (a bundle opened or closed).
    pub fn invalidate(&mut self) {
        self.built = false;
    }

    /// Build the groupings if they are out of date.
    pub fn refresh(&mut self, rows: &[Row]) {
        if self.built {
            return;
        }
        self.conversations = std::sync::Arc::new(conversations(rows));
        self.per_day = std::sync::Arc::new(per_day(rows));
        self.corroborated = std::sync::Arc::new(corroborated(rows));
        self.built = true;
        self.builds += 1;
    }

    /// `conversations(rows)` as last built; cheap to clone.
    pub fn conversations(&self) -> std::sync::Arc<Vec<(String, Vec<usize>)>> {
        std::sync::Arc::clone(&self.conversations)
    }

    /// `per_day(rows)` as last built; cheap to clone.
    pub fn per_day(&self) -> std::sync::Arc<Vec<(i64, usize)>> {
        std::sync::Arc::clone(&self.per_day)
    }

    /// `corroborated(rows)` as last built; cheap to clone.
    pub fn corroborated(&self) -> std::sync::Arc<std::collections::HashSet<String>> {
        std::sync::Arc::clone(&self.corroborated)
    }

    /// How many times the groupings have been built.
    pub fn builds(&self) -> usize {
        self.builds
    }
}

/// One CSV field, quoted when it needs to be. Control characters are written as \xNN so
/// the file stays one record per line.
pub fn csv_field(text: &str) -> String {
    let mut clean = String::with_capacity(text.len());
    for ch in text.chars() {
        if (ch as u32) < 0x20 || ch as u32 == 0x7f {
            clean.push_str(&format!("\\x{:02x}", ch as u32));
        } else {
            clean.push(ch);
        }
    }
    if clean.contains([',', '"']) || clean.starts_with(' ') || clean.ends_with(' ') {
        format!("\"{}\"", clean.replace('"', "\"\""))
    } else {
        clean
    }
}

/// The export header: comment lines that tie the file to the image, the bundle and the filter.
pub fn export_header(lines: &[(&str, String)]) -> String {
    let mut out = String::new();
    for (k, v) in lines {
        out.push_str(&format!("# {k}: {v}\n"));
    }
    out
}

pub fn export_findings(rows: &[Row], order: &[usize], header: &[(&str, String)]) -> String {
    let mut out = export_header(header);
    let names: Vec<_> = COLUMNS.iter().map(|c| csv_field(c.name())).collect();
    out.push_str(&names.join(","));
    out.push_str(",File offset,Page class,Basis\n");
    for &i in order {
        let r = &rows[i];
        let mut cells: Vec<String> = COLUMNS.iter().map(|c| csv_field(&c.text(r))).collect();
        cells.push(
            r.finding
                .file_offset
                .map(|v| format!("{v:#x}"))
                .unwrap_or_default(),
        );
        cells.push(csv_field(&r.finding.page_class));
        cells.push(csv_field(&r.finding.basis));
        out.push_str(&cells.join(","));
        out.push('\n');
    }
    out
}
