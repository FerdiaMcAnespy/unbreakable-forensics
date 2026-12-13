//! The viewer window. Layout follows the examination tools examiners already know:
//! a tree of categories with counts on the left, the selected view in the middle,
//! and the details of the selected item, with where it was found, on the right.

use crate::ui::icons::{self, Icon};
use crate::ui::palette::{CommandPalette, PaletteAction};
use crate::ui::theme;
use eframe::egui::{self, Color32, RichText, Sense, Stroke, Vec2};
use egui_extras::{Column as TCol, TableBuilder};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use ufviewer::bundle::{
    check_title, Bundle, CarvedPicture, CodePageRow, HashCheck, HiddenProcessRow, IndicatorMatch,
    KernelCheck, KernelTextRow, LinkRow, OpenFile, PagePermRow, PageRun, PhoneFile, PhoneRecord,
    Process, ProcessIndicator, Region, Source,
};
use ufviewer::compareview::{self, CompareFolder};
use ufviewer::discover::{self, DiscoveredItem, ItemKind};
use ufviewer::help;
use ufviewer::hex::{self, ROW};
use ufviewer::hookview::{self, HookFolder};
use ufviewer::image::{self, Format, Image};
use ufviewer::ipcview::{self, ChannelsFolder};
use ufviewer::kcode::{self, Placement};
use ufviewer::map;
use ufviewer::model::{self, Category, Column, Filter, Row, CATEGORIES, COLUMNS};
use ufviewer::passwords;
use ufviewer::phone;
use ufviewer::procview;
use ufviewer::search::{self, Hit, Mode, Progress, MODES};
use ufviewer::signatures::{self, BUILT_IN};
use ufviewer::tags;
use ufviewer::triageview::{self, TriageFolder};

// The pages are child modules of this one, so they use App's private fields and helpers
// without making them public; app.rs keeps the App struct, the frame loop and the page switch.
#[path = "pages/mod.rs"]
mod pages;

const ACCENT: Color32 = theme::ACCENT;
// Status colours of the shared design system (art.py NOT_EXPLAINED, RED, GREEN, SECONDARY).
const WARN: Color32 = Color32::from_rgb(0xe8, 0xb8, 0x4a);
const BAD: Color32 = Color32::from_rgb(0xff, 0x5a, 0x4d);
const GOOD: Color32 = theme::OK;
const MUTED: Color32 = theme::MUTED;
/// The most words of one hop the Hook triage page lists (64 KiB).
const HOP_LINES: usize = 16 * 1024;

#[derive(PartialEq, Clone, Copy)]
enum View {
    Overview,
    Findings,
    Messages,
    Timeline,
    Map,
    Processes,
    Threats,
    KernelCode,
    Hooks,
    Triage,
    Compare,
    Channels,
    MemoryMap,
    Search,
    Raw,
    Phone,
    Images,
    Passwords,
    Linked,
    Sources,
    Rebuild,
    Tools,
    Jobs,
}

const VIEWS: &[(View, &str)] = &[
    (View::Overview, "Overview"),
    (View::Findings, "Findings"),
    (View::Messages, "Messages"),
    (View::Timeline, "Timeline"),
    (View::Map, "Map"),
    (View::Processes, "Processes"),
    (View::Threats, "Threat checks"),
    (View::KernelCode, "Kernel code"),
    (View::Hooks, "Hook triage"),
    (View::Triage, "Process triage"),
    (View::Compare, "Compare runs"),
    (View::Channels, "Channels"),
    (View::MemoryMap, "Memory map"),
    (View::Search, "Search"),
    (View::Raw, "Raw data"),
    (View::Phone, "Phone storage"),
    (View::Images, "Images & media"),
    (View::Passwords, "Passwords & logins"),
    (View::Linked, "RAM and storage"),
    (View::Sources, "Sources"),
    (View::Rebuild, "Rebuild in emulator"),
    (View::Tools, "External tools"),
    (View::Jobs, "Jobs"),
];

/// Hits and whether the match limit stopped the search, or an error.
type SearchResult = Result<(Vec<Hit>, bool), String>;

#[derive(Default, Clone)]
struct ImageHash {
    done: u64,
    total: u64,
    result: Option<Result<String, String>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Step {
    PrevHeader,
    NextHeader,
    PrevFooter,
    NextFooter,
}

#[derive(Clone, PartialEq)]
enum Scope {
    Whole,
    Label(String),
    Process(i64),
    Range(usize),
}

impl Scope {
    fn describe(&self) -> String {
        match self {
            Scope::Whole => "whole image".into(),
            Scope::Label(l) => format!("pages labelled {l}"),
            Scope::Process(p) => format!("anonymous pages of PID {p}"),
            Scope::Range(i) => format!("LiME range {i}"),
        }
    }
}

struct SearchJob {
    progress: Arc<Progress>,
    result: Arc<Mutex<Option<SearchResult>>>,
    query: String,
    mode: Mode,
    scope: Scope,
}

#[derive(Clone)]
struct SearchDone {
    hits: Vec<Hit>,
    limited: bool,
    query: String,
    mode: Mode,
    ignore_case: bool,
    scope: Scope,
    cancelled: bool,
}

/// What to do at a kernel address a check or a kernel code row names.
#[derive(Clone, Copy, PartialEq)]
enum AddressAction {
    GoTo,
    Disassemble,
    Export,
}

/// What the details pane shows.
#[derive(Clone, Copy, PartialEq)]
enum Selection {
    None,
    Finding(usize),
    Hit(usize),
    Run(usize),
}

/// One job started from this window: what it is, the folder it writes, when it started and its log.
struct Job {
    title: String,
    folder: PathBuf,
    started: std::time::Instant,
    log: ufviewer::launch::RebuildSlot,
}

pub struct App {
    view: View,
    bundle_path: String,
    rebuild_confirm: bool,
    /// Output of the rebuild started from this window, if any.
    rebuild_job: Option<ufviewer::launch::RebuildSlot>,
    /// The External tools page: a path typed for each tool, and the output of the last
    /// `reverse-tools` run started from it.
    tool_paths: [String; 3],
    tools_job: Option<ufviewer::launch::RebuildSlot>,
    /// The window title last sent to the system.
    window_title: String,
    /// Jobs started from this window (design section 3, item 2), and the PID whose
    /// "Start reverse engineering" plan is open.
    jobs: Vec<Job>,
    reverse_confirm: Option<i64>,
    /// The code object (address and tool) whose handover plan is open on the Process triage page.
    handover_confirm: Option<(String, &'static str)>,
    image_path: String,
    bundle: Option<Bundle>,
    bundle_check: Option<Result<HashCheck, String>>,
    bundle_sha: String,
    image: Option<Arc<Image>>,
    image_hash: Arc<Mutex<ImageHash>>,
    message: String,

    rows: Vec<Row>,
    processes: Vec<Process>,
    kernel_checks: Vec<KernelCheck>,
    /// The clean kernel comparison's rows (bundle format 6), possible inline hooks first.
    kernel_text_rows: Vec<KernelTextRow>,
    /// The changed code pages in processes (bundle format 10) and the one shown side by side.
    code_pages: Vec<CodePageRow>,
    code_page_pick: Option<usize>,
    /// The kernel page-permission rows (bundle format 11), and the state and text they are filtered by.
    page_perms: Vec<PagePermRow>,
    page_perm_state: usize,
    page_perm_filter: String,
    /// A reverse-hook folder opened on the Hook triage page, its path box and the hook shown.
    hooks: Option<HookFolder>,
    hook_path: String,
    hook_selected: usize,
    /// A compare-runs folder opened on the Compare runs page, its path box, the filter typed for
    /// it and the rows that filter shows.
    compare: Option<CompareFolder>,
    compare_path: String,
    compare_filter: String,
    compare_shown: (String, Vec<usize>),
    /// A reverse-process folder opened on the Process triage page, its path box, the table shown
    /// and the filter typed for it.
    triage: Option<TriageFolder>,
    triage_path: String,
    triage_table: usize,
    triage_filter: String,
    /// The rows the filter last gave, kept until the table or the filter changes.
    triage_shown: (usize, String, Vec<usize>),
    /// The handover jobs found beside the triage folder, by code object address.
    triage_jobs: Vec<(String, Vec<triageview::JobEntry>)>,
    /// A channels folder opened on the Channels page, its path box, the filter and the rows it
    /// last gave (None until the filter is first applied to a newly opened folder).
    channels: Option<ChannelsFolder>,
    channels_path: String,
    channels_filter: String,
    channels_shown: Option<(String, Vec<usize>)>,
    kernel_text_pick: Option<usize>,
    /// kimage_voffset and the kernel text bounds the bundle recorded, for Go to.
    placement: Placement,
    /// A virtual and physical page from a kernel address the examiner went to; used for the
    /// export row when no finding with both addresses is selected.
    pinned_translation: Option<ufviewer::export::Translation>,
    process_indicators: Vec<ProcessIndicator>,
    /// Hits of an indicator file (bundle format 9); kept apart from the rule-based process indicators.
    indicator_matches: Vec<IndicatorMatch>,
    /// Every process's open files (bundle format 7), and the hidden process check's rows.
    open_files: Vec<OpenFile>,
    hidden_rows: Vec<HiddenProcessRow>,
    regions: Vec<Region>,
    runs: Vec<PageRun>,
    sources: Vec<Source>,
    phone_records: Vec<PhoneRecord>,
    phone_files: Vec<PhoneFile>,
    /// The pictures carved from memory (bundle format 12), for the Images & media page.
    carved: Vec<CarvedPicture>,
    links: Vec<LinkRow>,
    phone_filter: String,
    phone_pick: Option<usize>,
    show_secrets: bool,
    link_filter: String,
    link_status: usize,
    link_pick: Option<usize>,
    finding_count_by_pid: BTreeMap<i64, usize>,
    map_selected: Option<i64>,
    map_hidden: BTreeSet<String>,

    filter: Filter,
    order: Vec<usize>,
    /// The Findings table's rows: `order`, or its first row of each group of identical values.
    shown: Vec<usize>,
    /// For each shown row, every row with the same category, kind, value, sender and time.
    copies: HashMap<usize, Vec<usize>>,
    group_copies: bool,
    /// Rows in each assessment section under the other filters, so each section button shows its size.
    verdict_counts: [usize; model::VERDICTS.len()],
    sort_col: Column,
    sort_asc: bool,
    dirty: bool,
    /// Messages and Timeline groupings, rebuilt in `refresh` only when the rows change.
    view_cache: model::ViewCache,
    selection: Selection,
    scroll_table_to: Option<usize>,

    tags: BTreeMap<i64, tags::Tag>,
    tags_saved: bool,
    note_edit: String,

    conversation: Option<String>,
    proc_filter: String,
    proc_tree: bool,
    proc_selected: Option<i64>,
    /// The per-process page's tab: 0 details, 1 memory mappings.
    proc_tab: usize,
    /// Scroll the process table to the selected row on the next frame (after a jump to a parent).
    proc_scroll: bool,
    run_filter: String,
    /// The Memory map page's two memory views.
    mem: ufviewer::pageview::State,

    search_mode: Mode,
    search_query: String,
    search_ignore_case: bool,
    search_scope: Scope,
    search_limit: usize,
    search_job: Option<SearchJob>,
    search_done: Option<SearchDone>,

    cursor: u64,
    highlight: Option<(u64, u64)>,
    /// The "where to look" line of the finding last opened in the raw view, shown while its highlight is.
    where_line: Option<((u64, u64), String)>,
    jump: String,
    jump_physical: bool,
    /// Region export for Ghidra or IDA: start, length, virtual or physical, parent folder.
    export_start: String,
    export_len: String,
    export_virtual: bool,
    export_parent: String,
    /// The last arm64 disassembly of the export row's range, as text rows.
    disasm_rows: Vec<String>,
    signature: usize,
    custom: String,
    scroll_to: Option<u64>,
    hex_window: u64,
    find_text: String,
    find_mode: usize,
    /// A running find: (offset found, needle length), filled in by the worker thread.
    find_job: Option<FindSlot>,

    inspector_open: bool,
    palette: CommandPalette,
    discovered: Vec<DiscoveredItem>,
    /// The PC folder scan; off from the start with UFVIEWER_NO_DISCOVERY, and switchable in the menu.
    scan_pc: bool,
}

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

fn label_colour(label: &str) -> Color32 {
    match label {
        "physical RAM" => Color32::from_rgb(70, 150, 220),
        "zram" => Color32::from_rgb(170, 110, 220),
        "page cache" => Color32::from_rgb(120, 180, 110),
        "not in this image" => Color32::from_rgb(90, 90, 90),
        _ => Color32::from_rgb(200, 160, 70),
    }
}

fn class_colour(class: &str) -> Color32 {
    match class {
        "anon" => Color32::from_rgb(70, 150, 220),
        "file" => Color32::from_rgb(120, 180, 110),
        "zsmalloc" => Color32::from_rgb(170, 110, 220),
        "free_buddy" | "free_unlisted" => Color32::from_rgb(70, 70, 75),
        "slab" | "vmalloc" | "kernel_compound" | "kernel_user_mapped" | "page_table"
        | "kernel_other" => Color32::from_rgb(220, 130, 70),
        "shmem" | "ksm" => Color32::from_rgb(80, 200, 200),
        "not_in_image" => Color32::from_rgb(40, 40, 40),
        _ => Color32::from_rgb(200, 180, 80),
    }
}

fn hex_opt(v: Option<u64>) -> String {
    v.map(|n| format!("{n:#x}")).unwrap_or_else(|| "-".into())
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() {
        "-"
    } else {
        s
    }
}

fn size_text(bytes: u64) -> String {
    const UNITS: &[&str] = &["bytes", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} bytes")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn kv(ui: &mut egui::Ui, k: &str, v: impl Into<String>) {
    ui.label(RichText::new(k).color(MUTED));
    let v: String = v.into();
    ui.add(egui::Label::new(if v.is_empty() { "-".to_string() } else { v }).wrap());
    ui.end_row();
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(title).strong().color(ACCENT));
        info_dot(ui, help::text(title));
    });
    ui.separator();
}

/// A small circled "i" that shows `text` while the pointer is over it (from 1.0.0). Nothing is drawn
/// when there is no text.
fn info_dot(ui: &mut egui::Ui, text: &str) {
    if text.is_empty() {
        return;
    }
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
    let colour = if resp.hovered() { ACCENT } else { MUTED };
    let p = ui.painter();
    p.circle_stroke(rect.center(), 6.5, Stroke::new(1.2, colour));
    p.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        "i",
        egui::FontId::proportional(10.5),
        colour,
    );
    resp.on_hover_ui(|ui| {
        ui.set_max_width(340.0);
        ui.label(text);
    });
}

/// A thin coloured stripe, then the label, then a count on the right: one row of the tree.
fn tree_row(ui: &mut egui::Ui, colour: Color32, label: &str, count: usize, selected: bool) -> bool {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 20.0), Sense::click());
    let p = ui.painter();
    if selected {
        p.rect_filled(rect, 2.0, ACCENT.gamma_multiply(0.35));
    } else if resp.hovered() {
        p.rect_filled(rect, 2.0, Color32::from_white_alpha(12));
    }
    p.rect_filled(
        egui::Rect::from_min_size(rect.min, Vec2::new(4.0, rect.height())),
        0.0,
        colour,
    );
    let font = egui::TextStyle::Body.resolve(ui.style());
    let text_col = ui.visuals().text_color();
    p.text(
        rect.min + Vec2::new(10.0, 10.0),
        egui::Align2::LEFT_CENTER,
        label,
        font.clone(),
        text_col,
    );
    p.text(
        rect.right_center() - Vec2::new(4.0, 0.0),
        egui::Align2::RIGHT_CENTER,
        count.to_string(),
        font,
        MUTED,
    );
    resp.clicked()
}

fn toggle<T: PartialEq + Clone>(list: &mut Vec<T>, item: &T) {
    if let Some(i) = list.iter().position(|x| x == item) {
        list.remove(i);
    } else {
        list.push(item.clone());
    }
}

impl App {
    pub fn new(bundle: Option<String>, image: Option<String>) -> App {
        let mut app = App {
            view: View::Overview,
            bundle_path: bundle.unwrap_or_default(),
            rebuild_confirm: false,
            rebuild_job: None,
            tool_paths: Default::default(),
            tools_job: None,
            window_title: String::new(),
            jobs: Vec::new(),
            reverse_confirm: None,
            handover_confirm: None,
            image_path: image.unwrap_or_default(),
            bundle: None,
            bundle_check: None,
            bundle_sha: String::new(),
            image: None,
            image_hash: Arc::new(Mutex::new(ImageHash::default())),
            message:
                "Open a bundle (viewer.sqlite) and its RAM image, or drop them on this window."
                    .into(),
            rows: Vec::new(),
            processes: Vec::new(),
            kernel_checks: Vec::new(),
            kernel_text_rows: Vec::new(),
            code_pages: Vec::new(),
            code_page_pick: None,
            page_perms: Vec::new(),
            page_perm_state: 0,
            page_perm_filter: String::new(),
            hooks: None,
            hook_path: String::new(),
            triage: None,
            triage_path: String::new(),
            triage_table: 0,
            triage_filter: String::new(),
            triage_shown: (usize::MAX, String::new(), Vec::new()),
            triage_jobs: Vec::new(),
            channels: None,
            channels_path: String::new(),
            channels_filter: String::new(),
            channels_shown: None,
            hook_selected: 0,
            compare: None,
            compare_path: String::new(),
            compare_filter: String::new(),
            compare_shown: (String::new(), Vec::new()),
            kernel_text_pick: None,
            placement: Placement::default(),
            pinned_translation: None,
            process_indicators: Vec::new(),
            indicator_matches: Vec::new(),
            open_files: Vec::new(),
            hidden_rows: Vec::new(),
            regions: Vec::new(),
            runs: Vec::new(),
            sources: Vec::new(),
            phone_records: Vec::new(),
            phone_files: Vec::new(),
            carved: Vec::new(),
            links: Vec::new(),
            phone_filter: String::new(),
            phone_pick: None,
            show_secrets: false,
            link_filter: String::new(),
            link_status: 0,
            link_pick: None,
            finding_count_by_pid: BTreeMap::new(),
            map_selected: None,
            map_hidden: BTreeSet::new(),
            filter: Filter::default(),
            order: Vec::new(),
            shown: Vec::new(),
            copies: HashMap::new(),
            group_copies: true,
            verdict_counts: [0; model::VERDICTS.len()],
            sort_col: Column::Id,
            sort_asc: true,
            dirty: true,
            view_cache: model::ViewCache::default(),
            selection: Selection::None,
            scroll_table_to: None,
            tags: BTreeMap::new(),
            tags_saved: true,
            note_edit: String::new(),
            conversation: None,
            proc_filter: String::new(),
            proc_tree: true,
            proc_selected: None,
            proc_tab: 0,
            proc_scroll: false,
            run_filter: String::new(),
            mem: Default::default(),
            search_mode: Mode::Ascii,
            search_query: String::new(),
            search_ignore_case: true,
            search_scope: Scope::Whole,
            search_limit: 100_000,
            search_job: None,
            search_done: None,
            cursor: 0,
            highlight: None,
            where_line: None,
            jump: String::new(),
            jump_physical: true,
            export_start: String::new(),
            export_len: String::new(),
            export_virtual: false,
            export_parent: String::new(),
            disasm_rows: Vec::new(),
            signature: 0,
            custom: String::new(),
            scroll_to: None,
            hex_window: 0,
            find_text: String::new(),
            find_mode: 0,
            find_job: None,
            inspector_open: true,
            palette: CommandPalette::default(),
            discovered: Vec::new(),
            scan_pc: discover::discovery_enabled(
                std::env::var("UFVIEWER_NO_DISCOVERY").ok().as_deref(),
            ),
        };
        if !app.bundle_path.is_empty() {
            app.open_bundle();
        }
        if !app.image_path.is_empty() {
            app.open_image();
        }
        app.refresh_discovery();
        // For documentation screenshots: UFVIEWER_VIEW picks the starting view and
        // UFVIEWER_SELECT the finding (by ID) to select. Neither changes any file.
        if let Ok(v) = std::env::var("UFVIEWER_VIEW") {
            if let Some((view, _)) = VIEWS.iter().find(|(_, n)| n.eq_ignore_ascii_case(&v)) {
                app.view = *view;
            }
        }
        if let Some(id) = std::env::var("UFVIEWER_SELECT")
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
        {
            if let Some(i) = app.rows.iter().position(|r| r.finding.id == id) {
                app.select_finding(i);
            }
            // The Map tab reads the same finding IDs, so a pin can be pre-selected too.
            app.map_selected = Some(id);
        }
        if let Ok(q) = std::env::var("UFVIEWER_SEARCH") {
            app.search_query = q;
            app.start_search();
        }
        if let Ok(c) = std::env::var("UFVIEWER_CONVERSATION") {
            app.conversation = Some(c);
        }
        if let (View::Raw, Selection::Finding(i)) = (app.view, app.selection) {
            if let Some(pa) = app.rows[i].finding.physical_address {
                let len = model::byte_length(&app.rows[i].finding);
                app.go_raw_physical(pa, len);
            }
        }
        if let Some(p) = std::env::var("UFVIEWER_PID")
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
        {
            app.proc_selected = Some(p);
        }
        app
    }

    // ---------------------------------------------------------------- opening

    fn open_bundle(&mut self) {
        let path = PathBuf::from(self.bundle_path.trim());
        match Bundle::open(&path) {
            Ok(b) => {
                let rows = match b.findings() {
                    Ok(f) => model::rows(f),
                    Err(e) => {
                        self.message =
                            format!("The bundle opened but its findings could not be read: {e}");
                        Vec::new()
                    }
                };
                self.bundle_check = Some(b.check_hash());
                self.bundle_sha = image::sha256_file(&path, |_, _| {}).unwrap_or_default();
                self.processes = b.processes();
                self.kernel_checks = b.kernel_checks();
                self.kernel_text_rows = b.kernel_text_rows();
                self.kernel_text_pick = None;
                self.code_pages = b.code_pages();
                self.code_page_pick = None;
                self.page_perms = b.kernel_page_permissions();
                self.page_perm_state = 0;
                self.page_perm_filter.clear();
                self.placement = Placement::from_meta(&b.meta);
                self.pinned_translation = None;
                self.process_indicators = b.process_indicators();
                self.indicator_matches = b.indicator_matches();
                self.open_files = b.open_files();
                self.hidden_rows = b.hidden_process_rows();
                self.regions = b.regions();
                self.runs = b.page_runs();
                self.mem = Default::default();
                self.sources = b.sources();
                self.phone_records = b.phone_records();
                self.phone_files = b.phone_files();
                self.carved = b.carved_pictures();
                self.links = b.links();
                self.phone_pick = None;
                self.link_pick = None;
                self.show_secrets = false;
                self.finding_count_by_pid = BTreeMap::new();
                for r in &rows {
                    if let Some(p) = r.finding.pid {
                        *self.finding_count_by_pid.entry(p).or_insert(0) += 1;
                    }
                }
                self.rows = rows;
                self.tags = match tags::load_labelled(&tags::path_for(&path)) {
                    Ok(t) => t,
                    Err(e) => {
                        self.message = format!("Tags file not read ({e}); starting with no tags.");
                        BTreeMap::new()
                    }
                };
                self.tags_saved = true;
                self.filter = Filter::default();
                self.selection = Selection::None;
                self.dirty = true;
                // Rebuilt here, not on the next frame: a bundle opened from the top bar is drawn
                // after this frame's refresh, so the Messages view must not see the old indices.
                self.view_cache.invalidate();
                self.view_cache.refresh(&self.rows);
                self.bundle = Some(b);
                if self.message.starts_with("Open a bundle") || self.message.is_empty() {
                    self.message =
                        format!("Bundle opened read-only: {} findings.", self.rows.len());
                }
            }
            Err(e) => {
                self.bundle = None;
                self.rows.clear();
                self.view_cache.invalidate();
                self.view_cache.refresh(&self.rows);
                self.dirty = true;
                self.phone_records.clear();
                self.phone_files.clear();
                self.carved.clear();
                self.links.clear();
                self.message = e;
            }
        }
    }

    fn open_image(&mut self) {
        let path = PathBuf::from(self.image_path.trim());
        match Image::open(&path) {
            Ok(img) => {
                self.image = Some(Arc::new(img));
                if self.bundle.is_none() && self.view == View::Overview {
                    self.view = View::Raw;
                }
                self.cursor = 0;
                self.highlight = None;
                self.search_done = None;
                self.message = "Image mapped read-only; hashing it in the background.".into();
                let state = Arc::new(Mutex::new(ImageHash::default()));
                self.image_hash = state.clone();
                std::thread::spawn(move || {
                    let progress = state.clone();
                    let result = image::sha256_file(&path, |done, total| {
                        if let Ok(mut s) = progress.lock() {
                            s.done = done;
                            s.total = total;
                        }
                    })
                    .map_err(|e| e.to_string());
                    if let Ok(mut s) = state.lock() {
                        s.result = Some(result);
                    }
                });
            }
            Err(e) => {
                self.image = None;
                self.message = format!("Cannot open the image: {e}");
            }
        }
    }

    fn take_dropped(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        });
        for p in dropped {
            let name = p.to_string_lossy().to_string();
            if name.ends_with(".sqlite") {
                self.bundle_path = name;
                self.open_bundle();
            } else {
                self.image_path = name;
                self.open_image();
            }
        }
    }

    fn image_sha(&self) -> String {
        self.image_hash
            .lock()
            .ok()
            .and_then(|s| s.result.clone())
            .and_then(Result::ok)
            .unwrap_or_default()
    }

    // ---------------------------------------------------------------- filtering

    fn refresh(&mut self) {
        // The rows change only when a bundle is opened or closed, so this is cheap on other frames.
        self.view_cache.refresh(&self.rows);
        if !self.dirty {
            return;
        }
        let selected_id = match self.selection {
            Selection::Finding(i) => self.rows.get(i).map(|r| r.finding.id),
            _ => None,
        };
        let every_section = model::Filter {
            verdict: None,
            ..self.filter.clone()
        };
        self.verdict_counts = [0; model::VERDICTS.len()];
        self.order.clear();
        let seen = self.view_cache.corroborated();
        for (i, row) in self.rows.iter().enumerate() {
            let tag = self.tags.get(&row.finding.id);
            if every_section.matches(row, tag.is_some())
                && every_section.passes_tags(tag, model::is_suggested(row, &seen))
            {
                let v = model::verdict_index(&row.finding);
                self.verdict_counts[v] += 1;
                if self.filter.verdict.is_none_or(|want| want == v) {
                    self.order.push(i);
                }
            }
        }
        model::sort(&self.rows, &mut self.order, self.sort_col, self.sort_asc);
        (self.shown, self.copies) = if self.group_copies {
            model::group(&self.rows, &self.order)
        } else {
            (self.order.clone(), HashMap::new())
        };
        if let Some(id) = selected_id {
            if !self.order.iter().any(|&i| self.rows[i].finding.id == id) {
                self.selection = Selection::None;
            }
        }
        self.dirty = false;
    }

    fn select_finding(&mut self, i: usize) {
        self.selection = Selection::Finding(i);
        self.pinned_translation = None;
        let f = &self.rows[i].finding;
        self.note_edit = self
            .tags
            .get(&f.id)
            .map(|t| t.note.clone())
            .unwrap_or_default();
    }

    fn go_raw_physical(&mut self, physical: u64, len: u64) {
        let Some(img) = &self.image else {
            self.message = "Open the image to see the raw bytes.".into();
            return;
        };
        match img.offset_of(physical) {
            Some(off) => {
                self.cursor = off;
                self.highlight = Some((off, len.max(1)));
                self.scroll_to = Some(off);
                self.view = View::Raw;
            }
            None => self.message = format!("Physical address {physical:#x} is not in this image."),
        }
    }

    /// The process memory region that holds a finding's virtual address, when the bundle lists it.
    fn region_of(&self, f: &ufviewer::bundle::Finding) -> Option<&Region> {
        let (pid, va) = (f.pid?, f.virtual_address?);
        self.regions.iter().find(|r| {
            r.pid == Some(pid) && r.start.is_some_and(|s| s <= va) && r.end.is_some_and(|e| va < e)
        })
    }

    /// Double-click on a finding: select it, show its bytes highlighted in the raw view, and say where else
    /// to look (process, region and backing file, physical page, file of a page-cache page).
    pub(in crate::app) fn jump_to_finding(&mut self, i: usize) {
        self.select_finding(i);
        let f = self.rows[i].finding.clone();
        let region = self.region_of(&f);
        let line = model::where_to_look(&f, region);
        let Some(img) = self.image.clone() else {
            self.message = format!("Open the image to see the raw bytes. {line}");
            return;
        };
        match model::raw_target(&f, |pa| img.offset_of(pa)) {
            Some((off, len)) if off < img.len() => {
                self.go_raw_offset(off, len);
                self.where_line = Some(((off, len.max(1)), line));
            }
            _ => self.message = format!("This finding has no offset in this image. {line}"),
        }
    }

    /// Open the raw view at an image file offset given on the command line (`--at`, `--len`); a finding
    /// recorded at that offset is selected so its "where to look" line shows.
    pub fn open_at(&mut self, off: u64, len: u64) {
        if let Some(i) = self
            .rows
            .iter()
            .position(|r| r.finding.file_offset == Some(off))
        {
            self.jump_to_finding(i);
            if self.highlight.is_some() {
                return;
            }
        }
        match &self.image {
            Some(img) if off < img.len() => self.go_raw_offset(off, len),
            Some(_) => self.message = format!("Offset {off:#x} is past the end of the image."),
            None => self.message = "Open the image to see the raw bytes.".into(),
        }
    }

    fn go_raw_offset(&mut self, off: u64, len: u64) {
        self.cursor = off;
        self.highlight = Some((off, len.max(1)));
        self.scroll_to = Some(off);
        self.view = View::Raw;
    }

    fn export(&mut self, name: &str, text: String) {
        let dir = Path::new(self.bundle_path.trim())
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_default();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let path = dir.join(format!("{name}-{stamp}.csv"));
        if path.exists() {
            self.message = format!("{} already exists; nothing written.", path.display());
            return;
        }
        match std::fs::write(&path, text) {
            Ok(()) => self.message = format!("Wrote {}", path.display()),
            Err(e) => self.message = format!("Could not write {}: {e}", path.display()),
        }
    }

    fn export_header(&self, what: &str, filter: String) -> Vec<(&'static str, String)> {
        let meta = |k: &str| {
            self.bundle
                .as_ref()
                .and_then(|b| b.meta.get(k).cloned())
                .unwrap_or_default()
        };
        vec![
            ("export", what.to_string()),
            ("viewer", format!("ufviewer {}", env!("CARGO_PKG_VERSION"))),
            ("bundle", self.bundle_path.trim().to_string()),
            ("bundle_sha256", self.bundle_sha.clone()),
            ("bundle_tool", meta("tool")),
            ("image", self.image_path.trim().to_string()),
            ("image_sha256", self.image_sha()),
            ("image_sha256_recorded_in_bundle", meta("image_sha256")),
            ("filter", filter),
            (
                "note",
                "Candidates only; each row says where it was found. Nothing here is confirmed."
                    .into(),
            ),
        ]
    }

    fn save_tags(&mut self) {
        let path = tags::path_for(Path::new(self.bundle_path.trim()));
        match tags::save_labelled(&path, &self.tags, &self.bundle_sha) {
            Ok(()) => {
                self.tags_saved = true;
                self.message = format!("Tags saved to {}", path.display());
            }
            Err(e) => self.message = format!("Tags not saved: {e}"),
        }
    }

    fn refresh_discovery(&mut self) {
        let context_dir = if !self.bundle_path.is_empty() {
            Path::new(&self.bundle_path).parent().map(Path::to_path_buf)
        } else if !self.image_path.is_empty() {
            Path::new(&self.image_path).parent().map(Path::to_path_buf)
        } else {
            None
        };
        if !self.scan_pc {
            self.discovered.clear();
            return;
        }
        let roots = discover::default_roots();
        self.discovered = discover::discover_local(context_dir.as_deref(), &roots, 40);
    }

    fn apply_palette_action(&mut self, action: PaletteAction) {
        match action {
            PaletteAction::GoView(key) => {
                self.view = match key {
                    "overview" => View::Overview,
                    "findings" => View::Findings,
                    "messages" => View::Messages,
                    "timeline" => View::Timeline,
                    "map" => View::Map,
                    "processes" => View::Processes,
                    "threats" => View::Threats,
                    "kernel_code" => View::KernelCode,
                    "hook_triage" => View::Hooks,
                    "process_triage" => View::Triage,
                    "compare_runs" => View::Compare,
                    "channels" => View::Channels,
                    "memory_map" => View::MemoryMap,
                    "search" => View::Search,
                    "raw" => View::Raw,
                    "phone" => View::Phone,
                    "linked" => View::Linked,
                    "sources" => View::Sources,
                    "external_tools" => View::Tools,
                    "jobs" => View::Jobs,
                    _ => self.view,
                };
            }
            PaletteAction::JumpPhysical(addr) => {
                self.go_raw_physical(addr, 16);
            }
            PaletteAction::JumpPid(pid) => {
                self.proc_selected = Some(i64::from(pid));
                self.proc_filter = pid.to_string();
                self.view = View::Processes;
            }
            PaletteAction::OpenBundle(p) => {
                self.bundle_path = p.display().to_string();
                self.open_bundle();
                self.refresh_discovery();
            }
            PaletteAction::OpenImage(p) => {
                self.image_path = p.display().to_string();
                self.open_image();
                self.refresh_discovery();
            }
            PaletteAction::ToggleInspector => {
                self.inspector_open = !self.inspector_open;
            }
            PaletteAction::RefreshDiscovery => {
                self.refresh_discovery();
                self.message = format!(
                    "Detected {} local RAM images/bundles on this PC.",
                    self.discovered.len()
                );
            }
        }
    }

    // ---------------------------------------------------------------- top and left

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(3.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Unbreakable Forensics")
                    .strong()
                    .color(theme::ACCENT),
            );
            theme::pill(ui, "READ-ONLY", theme::OK);
            // The case, as forensic viewers show it: the run folder and whether the bundle's hash
            // still matches the one recorded beside it (from 1.0.0).
            if let Some(b) = &self.bundle {
                let run = b.meta.get("run_folder").cloned().unwrap_or_default();
                if !run.is_empty() {
                    ui.label(RichText::new(run).strong());
                }
                let (word, colour, why) = match &self.bundle_check {
                    Some(Ok(HashCheck::Matches)) => (
                        "HASH MATCHES",
                        GOOD,
                        "The bundle's SHA-256 matches viewer.sqlite.sha256 beside it: the file is unchanged since that hash was written. It does not show the contents are true.",
                    ),
                    Some(Ok(HashCheck::Differs { .. })) => (
                        "HASH CHANGED",
                        BAD,
                        "The bundle's SHA-256 does not match the recorded value. See the Overview.",
                    ),
                    _ => (
                        "NOT VERIFIED",
                        WARN,
                        "No recorded hash to compare with, or the check could not run. See the Overview.",
                    ),
                };
                theme::pill(ui, word, colour);
                info_dot(ui, why);
            }
            ui.separator();

            // Auto-detected local images & bundles menu
            let det_label = format!("Detected on PC ({})", self.discovered.len());
            ui.menu_button(det_label, |ui| {
                ui.set_min_width(340.0);
                if ui
                    .checkbox(&mut self.scan_pc, "Scan this PC's folders (turn off for a demo or screen share)")
                    .changed()
                {
                    self.refresh_discovery();
                }
                if self.scan_pc && ui.button("Rescan PC for images & bundles").clicked() {
                    self.refresh_discovery();
                    ui.close();
                }
                ui.separator();
                if !self.scan_pc {
                    ui.label(
                        RichText::new("The PC folder scan is off; nothing on this PC is listed.")
                            .color(theme::MUTED),
                    );
                } else if self.discovered.is_empty() {
                    ui.label(
                        RichText::new("No .lime/.raw/.ram images or viewer.sqlite bundles found.")
                            .color(theme::MUTED),
                    );
                } else {
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        let items = self.discovered.clone();
                        for item in items {
                            let tag = match item.kind {
                                ItemKind::Bundle => "[Bundle]",
                                ItemKind::Image => "[RAM]",
                            };
                            let loc = if item.from_bundle_dir { "case" } else { "PC" };
                            let text = format!(
                                "{tag} {} ({}, {})",
                                item.label,
                                size_text(item.size_bytes),
                                loc
                            );
                            if ui
                                .button(text)
                                .on_hover_text(item.path.display().to_string())
                                .clicked()
                            {
                                match item.kind {
                                    ItemKind::Bundle => {
                                        self.bundle_path = item.path.display().to_string();
                                        self.open_bundle();
                                        self.refresh_discovery();
                                    }
                                    ItemKind::Image => {
                                        self.image_path = item.path.display().to_string();
                                        self.open_image();
                                        self.refresh_discovery();
                                    }
                                }
                                ui.close();
                            }
                        }
                    });
                }
            });

            // Compact Open menu (manual path or file dialog)
            ui.menu_button("Open...", |ui| {
                ui.set_min_width(340.0);
                ui.label(RichText::new("Viewer bundle (viewer.sqlite)").strong());
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.bundle_path)
                            .desired_width(220.0)
                            .hint_text("viewer.sqlite"),
                    );
                    #[cfg(windows)]
                    if ui.button("Browse").clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .add_filter("Viewer bundle", &["sqlite"])
                            .pick_file()
                        {
                            self.bundle_path = p.display().to_string();
                            self.open_bundle();
                            self.refresh_discovery();
                            ui.close();
                        }
                    }
                    if ui.button("Open").clicked() {
                        self.open_bundle();
                        self.refresh_discovery();
                        ui.close();
                    }
                });
                ui.add_space(6.0);
                ui.label(RichText::new("RAM image (.lime / .raw / .ram)").strong());
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.image_path)
                            .desired_width(220.0)
                            .hint_text("RAM image (.lime)"),
                    );
                    #[cfg(windows)]
                    if ui.button("Browse ").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                            self.image_path = p.display().to_string();
                            self.open_image();
                            self.refresh_discovery();
                            ui.close();
                        }
                    }
                    if ui.button("Open ").clicked() {
                        self.open_image();
                        self.refresh_discovery();
                        ui.close();
                    }
                });
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .button("Capturer")
                    .on_hover_text("Open the Unbreakable Forensics capture & analysis window")
                    .clicked()
                {
                    self.message = match ufviewer::launch::find_main_here() {
                        Some(p) => match ufviewer::launch::start_main(&p) {
                            Ok(()) => format!("Started {}.", p.display()),
                            Err(e) => format!("Could not start {}: {e}", p.display()),
                        },
                        None => format!(
                            "{} was not found: install with the setup wizard, or set UF_GUI to its path.",
                            ufviewer::launch::MAIN_NAME
                        ),
                    };
                }
                let insp_label = if self.inspector_open {
                    "Hide Inspector"
                } else {
                    "Show Inspector"
                };
                if ui
                    .button(insp_label)
                    .on_hover_text("Toggle right-hand Inspector drawer (Ctrl+I)")
                    .clicked()
                {
                    self.inspector_open = !self.inspector_open;
                }
                if ui
                    .button("Go to... (Ctrl+K)")
                    .on_hover_text("Open Command Palette to jump to views, 0xAddress, pid:N, or local images")
                    .clicked()
                {
                    self.palette.toggle();
                }
            });
        });
        ui.add_space(3.0);
    }

    fn nav_item(
        &mut self,
        ui: &mut egui::Ui,
        view: View,
        icon: Option<Icon>,
        label: &str,
        count: Option<usize>,
    ) {
        let selected = self.view == view;
        let text = match count {
            Some(n) => format!("{label} ({n})"),
            None => label.to_string(),
        };
        let icon_col = if selected {
            theme::ACCENT
        } else {
            theme::MUTED
        };
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            match icon {
                Some(icon) => {
                    icons::paint(ui, icon, icon_col);
                }
                // No icon of its own: the space is kept so every label starts at the same place.
                None => {
                    ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
                }
            }
            let rt = if selected {
                RichText::new(text).strong().color(theme::ACCENT)
            } else {
                RichText::new(text)
            };
            let about = VIEWS
                .iter()
                .find(|(v, _)| *v == view)
                .map(|(_, name)| help::text(name))
                .unwrap_or("");
            let resp = ui.add_sized(
                [ui.available_width(), 22.0],
                // The growing space after the text keeps the label at the left, beside its icon.
                egui::Button::selectable(selected, (rt, egui::Atom::grow())),
            );
            let resp = if about.is_empty() {
                resp
            } else {
                resp.on_hover_text(about)
            };
            if resp.clicked() {
                if self.view != view && !self.message.starts_with("Image mapped read-only; hashing")
                {
                    // A status message belongs to the view that made it. The hashing note stays
                    // because the result replaces it.
                    self.message.clear();
                }
                self.view = view;
            }
        });
    }

    fn is_image_file(f: &PhoneFile) -> bool {
        let lower = f.phone_path.to_ascii_lowercase();
        [".jpg", ".jpeg", ".png", ".webp", ".heic", ".gif", ".bmp"]
            .iter()
            .any(|ext| lower.ends_with(ext))
    }

    fn left_tree(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        // A scroll bar that is always drawn, so a list running below the window is seen to continue.
        ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
        let img_count = self
            .phone_files
            .iter()
            .filter(|f| Self::is_image_file(f))
            .count()
            + self.carved.len();
        egui::ScrollArea::vertical()
            .id_salt("left_nav_scroll")
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| {
                theme::nav_group_header(ui, "RAM only");
                self.nav_item(
                    ui,
                    View::Findings,
                    Some(Icon::Ram),
                    "Findings",
                    Some(self.rows.len()),
                );
                self.nav_item(
                    ui,
                    View::Processes,
                    Some(Icon::Process),
                    "Processes",
                    Some(self.processes.len()),
                );
                self.nav_item(
                    ui,
                    View::Threats,
                    Some(Icon::Shield),
                    "Threat checks",
                    self.threat_count(),
                );
                self.nav_item(
                    ui,
                    View::KernelCode,
                    None,
                    "Kernel code",
                    (!self.kernel_text_rows.is_empty()).then_some(self.kernel_text_rows.len()),
                );
                self.nav_item(
                    ui,
                    View::Hooks,
                    None,
                    "Hook triage",
                    self.hooks.as_ref().map(|h| h.hooks.len()),
                );
                self.nav_item(
                    ui,
                    View::Triage,
                    None,
                    "Process triage",
                    self.triage.as_ref().map(|t| t.tables[0].rows.len()),
                );
                self.nav_item(
                    ui,
                    View::Compare,
                    None,
                    "Compare runs",
                    self.compare.as_ref().map(|c| c.rows.len()),
                );
                self.nav_item(
                    ui,
                    View::Channels,
                    None,
                    "Channels",
                    self.channels.as_ref().map(|c| c.edges.rows.len()),
                );
                self.nav_item(
                    ui,
                    View::MemoryMap,
                    Some(Icon::Ram),
                    "Memory map",
                    Some(self.runs.len()),
                );
                self.nav_item(ui, View::Search, Some(Icon::Search), "Search RAM", None);
                self.nav_item(ui, View::Raw, Some(Icon::Hex), "Raw hex", None);

                theme::nav_group_header(ui, "Phone image");
                self.nav_item(
                    ui,
                    View::Phone,
                    Some(Icon::Phone),
                    "Phone storage",
                    Some(self.phone_records.len()),
                );
                self.nav_item(
                    ui,
                    View::Images,
                    Some(Icon::Image),
                    "Images & media",
                    Some(img_count),
                );

                theme::nav_group_header(ui, "Combined");
                self.nav_item(ui, View::Overview, Some(Icon::Combined), "Overview", None);
                self.nav_item(
                    ui,
                    View::Linked,
                    Some(Icon::Combined),
                    "Linked (RAM + phone)",
                    Some(self.links.len()),
                );
                self.nav_item(ui, View::Messages, Some(Icon::Sms), "Messages (SMS)", None);
                self.nav_item(ui, View::Passwords, Some(Icon::Key), "Passwords & logins", None);
                self.nav_item(ui, View::Timeline, Some(Icon::Timeline), "Timeline", None);
                self.nav_item(ui, View::Map, Some(Icon::Map), "Map", None);
                self.nav_item(
                    ui,
                    View::Sources,
                    Some(Icon::Wifi),
                    "Sources & files",
                    Some(self.sources.len()),
                );
                self.nav_item(ui, View::Rebuild, Some(Icon::Phone), "Rebuild in emulator", None);
                self.nav_item(ui, View::Tools, None, "External tools", None);
                let running = self
                    .jobs
                    .iter()
                    .filter(|j| j.log.lock().unwrap().ended.is_none())
                    .count();
                self.nav_item(
                    ui,
                    View::Jobs,
                    None,
                    "Jobs",
                    (running > 0).then_some(running),
                );

                ui.add_space(8.0);
                ui.separator();

                if self.bundle.is_none() {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("No bundle open. Use Detected on PC or Open... above.")
                            .color(theme::MUTED),
                    );
                    return;
                }
                if matches!(self.view, View::Raw) {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Raw hex shows every byte of the image. The findings filters do not \
                             apply here, so nothing is hidden.",
                        )
                        .color(theme::MUTED),
                    );
                    return;
                }
                let total = self.rows.len();
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{} of {total} shown", self.order.len()))
                            .color(theme::MUTED),
                    );
                    if !self.filter.is_empty() && ui.small_button("Clear").clicked() {
                        self.filter = Filter::default();
                        self.dirty = true;
                    }
                });
                let mut changed = false;
                egui::CollapsingHeader::new(RichText::new("Quick views").strong())
                    .default_open(true)
                    .show(ui, |ui| {
                        let focus: Vec<Category> = CATEGORIES
                            .iter()
                            .copied()
                            .filter(|c| c.is_focus())
                            .collect();
                        let n = self.rows.iter().filter(|r| r.category.is_focus()).count();
                        if tree_row(
                            ui,
                            rgb([235, 120, 60]),
                            "Typing, clipboard and logins",
                            n,
                            self.filter.categories == focus,
                        ) {
                            self.filter = Filter {
                                categories: focus,
                                ..Filter::default()
                            };
                            self.view = View::Findings;
                            changed = true;
                        }
                        let n = self
                            .rows
                            .iter()
                            .filter(|r| r.finding.temporary == "memory only")
                            .count();
                        let sel = self.filter.temporary == ["memory only".to_string()];
                        if tree_row(ui, rgb([90, 190, 120]), "Held only in memory", n, sel) {
                            self.filter = Filter {
                                temporary: vec!["memory only".into()],
                                ..Filter::default()
                            };
                            self.view = View::Findings;
                            changed = true;
                        }
                        let n = self
                            .rows
                            .iter()
                            .filter(|r| r.finding.temporary == "freed memory")
                            .count();
                        let sel = self.filter.temporary == ["freed memory".to_string()];
                        if tree_row(ui, rgb([150, 150, 160]), "In freed memory", n, sel) {
                            self.filter = Filter {
                                temporary: vec!["freed memory".into()],
                                ..Filter::default()
                            };
                            self.view = View::Findings;
                            changed = true;
                        }
                        let n = self.tags.len();
                        if tree_row(
                            ui,
                            rgb([240, 200, 60]),
                            "Tagged by me",
                            n,
                            self.filter.tagged_only,
                        ) {
                            self.filter = Filter {
                                tagged_only: !self.filter.tagged_only,
                                ..Filter::default()
                            };
                            self.view = View::Findings;
                            changed = true;
                        }
                        for (label, colour) in tags::LABELS {
                            let n = self.tags.values().filter(|t| t.label == *label).count();
                            if n == 0 {
                                continue;
                            }
                            let sel = self.filter.tag_label.as_deref() == Some(*label);
                            if tree_row(ui, rgb(*colour), &format!("  {label}"), n, sel) {
                                self.filter = Filter {
                                    tag_label: (!sel).then(|| label.to_string()),
                                    ..Filter::default()
                                };
                                self.view = View::Findings;
                                changed = true;
                            }
                        }
                        let seen = self.view_cache.corroborated();
                        let n = self
                            .rows
                            .iter()
                            .filter(|r| model::is_suggested(r, &seen))
                            .count();
                        if tree_row(
                            ui,
                            ACCENT,
                            "Suggested key evidence",
                            n,
                            self.filter.suggested_only,
                        ) {
                            self.filter = Filter {
                                suggested_only: !self.filter.suggested_only,
                                ..Filter::default()
                            };
                            self.view = View::Findings;
                            changed = true;
                        }
                    });
                egui::CollapsingHeader::new(RichText::new("Categories").strong())
                    .default_open(true)
                    .show(ui, |ui| {
                        let counts = model::count_by(&self.rows, |r| r.category);
                        for c in CATEGORIES {
                            let n = counts.get(c).copied().unwrap_or(0);
                            if n == 0 {
                                continue;
                            }
                            let icon = match c {
                                Category::Sms | Category::MessagingApps => Some(Icon::Sms),
                                Category::WiFi => Some(Icon::Wifi),
                                Category::Bluetooth => Some(Icon::Bluetooth),
                                Category::Location => Some(Icon::Map),
                                _ => None,
                            };
                            let clicked = ui
                                .horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    if let Some(ic) = icon {
                                        icons::paint(ui, ic, rgb(c.colour()));
                                    }
                                    tree_row(
                                        ui,
                                        rgb(c.colour()),
                                        c.name(),
                                        n,
                                        self.filter.categories.contains(c),
                                    )
                                })
                                .inner;
                            if clicked {
                                toggle(&mut self.filter.categories, c);
                                self.view = View::Findings;
                                changed = true;
                            }
                        }
                        if counts.is_empty() {
                            ui.label(RichText::new("No findings in this bundle.").color(MUTED));
                        }
                    });
                egui::CollapsingHeader::new(RichText::new("Where in memory").strong())
                    .default_open(true)
                    .show(ui, |ui| {
                        for (label, n) in
                            model::count_by(&self.rows, |r| r.finding.memory_label.clone())
                        {
                            let shown = if label.is_empty() {
                                "(no label)".to_string()
                            } else {
                                label.clone()
                            };
                            if tree_row(
                                ui,
                                label_colour(&label),
                                &shown,
                                n,
                                self.filter.memory_labels.contains(&label),
                            ) {
                                toggle(&mut self.filter.memory_labels, &label);
                                self.view = View::Findings;
                                changed = true;
                            }
                        }
                    });
                egui::CollapsingHeader::new(RichText::new("Temporary data").strong())
                    .default_open(false)
                    .show(ui, |ui| {
                        for (t, n) in model::count_by(&self.rows, |r| r.finding.temporary.clone()) {
                            let shown = if t.is_empty() {
                                "(not recorded)".to_string()
                            } else {
                                t.clone()
                            };
                            if tree_row(ui, MUTED, &shown, n, self.filter.temporary.contains(&t)) {
                                toggle(&mut self.filter.temporary, &t);
                                self.view = View::Findings;
                                changed = true;
                            }
                        }
                    });
                egui::CollapsingHeader::new(RichText::new("Apps and processes").strong())
                    .default_open(true)
                    .show(ui, |ui| {
                        let mut apps: Vec<(String, usize)> =
                            model::count_by(&self.rows, |r| model::app_name(&r.finding))
                                .into_iter()
                                .filter(|(a, _)| !a.is_empty())
                                .collect();
                        apps.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                        if apps.is_empty() {
                            ui.label(
                                RichText::new("No finding is tied to one process.").color(MUTED),
                            );
                        }
                        for (a, n) in apps.into_iter().take(40) {
                            let sel = self.filter.app.as_deref() == Some(a.as_str());
                            if tree_row(ui, ACCENT, &a, n, sel) {
                                self.filter.app = if sel { None } else { Some(a.clone()) };
                                self.view = View::Findings;
                                changed = true;
                            }
                        }
                    });
                if changed {
                    self.dirty = true;
                }
            });
    }

    // ---------------------------------------------------------------- details pane

    fn details(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Inspector").strong().size(14.0));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button("Hide")
                    .on_hover_text("Collapse Inspector drawer (Ctrl+I)")
                    .clicked()
                {
                    self.inspector_open = false;
                }
            });
        });
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| match self.selection {
                Selection::None => {
                    ui.label(
                        RichText::new(
                            "Select any row, search hit, or memory run to inspect its provenance.",
                        )
                        .color(theme::MUTED),
                    );
                }
                Selection::Finding(i) => self.finding_details(ui, i),
                Selection::Hit(i) => self.hit_details(ui, i),
                Selection::Run(i) => self.run_details(ui, i),
            });
    }

    fn finding_details(&mut self, ui: &mut egui::Ui, i: usize) {
        let Some(row) = self.rows.get(i).cloned() else {
            return;
        };
        let f = &row.finding;
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(4.0, 18.0), Sense::hover());
            ui.painter()
                .rect_filled(rect, 0.0, rgb(row.category.colour()));
            ui.label(RichText::new(row.category.name()).strong());
            ui.label(RichText::new(format!("#{}", f.id)).color(theme::MUTED));
        });
        // Cross-view quick pivots (Raw Hex, Process, Timeline)
        ui.horizontal_wrapped(|ui| {
            if let Some(pa) = f.physical_address {
                if ui.small_button(format!("Raw hex 0x{pa:x}")).clicked() {
                    let len = model::byte_length(f).max(16);
                    self.go_raw_physical(pa, len);
                }
            }
            if let Some(pid) = f.pid {
                if ui.small_button(format!("Process PID {pid}")).clicked() {
                    self.proc_selected = Some(pid);
                    self.proc_filter = pid.to_string();
                    self.view = View::Processes;
                }
            }
            if row.when.is_some() && ui.small_button("Timeline").clicked() {
                self.view = View::Timeline;
            }
        });
        egui::Frame::new()
            .fill(ui.visuals().extreme_bg_color)
            .corner_radius(4.0)
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(
                    egui::Label::new(RichText::new(or_dash(&f.value)).monospace().size(14.0))
                        .wrap(),
                );
            });
        if ui.small_button("Copy value").clicked() {
            ui.ctx().copy_text(f.value.clone());
        }

        let seen = self.view_cache.corroborated();
        let auto = model::auto_tags(&row, &seen);
        section(ui, "Suggested tags");
        if auto.is_empty() {
            ui.label(RichText::new("No rule applies to this row.").color(MUTED));
        } else {
            ui.horizontal_wrapped(|ui| {
                for t in &auto {
                    ui.label(
                        RichText::new(format!(" {} ", t.name))
                            .background_color(ACCENT.gamma_multiply(0.25)),
                    )
                    .on_hover_text(t.why);
                }
            });
            if model::is_suggested(&row, &seen) {
                ui.label(
                    RichText::new("The rules suggest this as key evidence. Nothing is tagged until you choose a label below.")
                        .color(WARN),
                );
            }
        }

        section(ui, "Tag and note");
        let current = self.tags.get(&f.id).map(|t| t.label.clone());
        ui.horizontal_wrapped(|ui| {
            for (label, colour) in tags::LABELS {
                let on = current.as_deref() == Some(*label);
                let text = RichText::new(*label).color(rgb(*colour));
                if ui
                    .selectable_label(on, if on { text.strong() } else { text })
                    .clicked()
                {
                    if on {
                        self.tags.remove(&f.id);
                    } else {
                        self.tags.insert(
                            f.id,
                            tags::Tag {
                                label: label.to_string(),
                                note: self.note_edit.clone(),
                            },
                        );
                    }
                    self.tags_saved = false;
                    self.dirty = true;
                }
            }
            // A tag from before 1.0.0, or with a label this viewer does not know, has no label button.
            let known = current
                .as_deref()
                .is_some_and(|c| tags::LABELS.iter().any(|(l, _)| *l == c));
            if current.is_some() && !known && ui.small_button("Remove tag").clicked() {
                self.tags.remove(&f.id);
                self.tags_saved = false;
                self.dirty = true;
            }
            if !self.tags_saved && ui.button("Save tags").clicked() {
                self.save_tags();
            }
        });
        if let Some(label) = &current {
            ui.label(
                RichText::new(format!("Tagged: {}", tags::shown(label)))
                    .color(rgb(tags::colour_of(label))),
            );
            let resp = ui.add(
                egui::TextEdit::multiline(&mut self.note_edit)
                    .desired_rows(2)
                    .hint_text("my note"),
            );
            if resp.changed() {
                if let Some(t) = self.tags.get_mut(&f.id) {
                    t.note = self.note_edit.clone();
                }
                self.tags_saved = false;
            }
        }

        let what = model::what_this_is(f);
        if !what.is_empty() {
            section(ui, "What this is");
            for line in &what {
                ui.add(egui::Label::new(line.as_str()).wrap());
            }
        }

        section(ui, "Assessment");
        let (_, name) = model::VERDICTS[model::verdict_index(f)];
        ui.label(RichText::new(name).strong());
        ui.add(
            egui::Label::new(RichText::new(if f.verdict.is_empty() {
                "The report's rules do not cover this kind of row, or the bundle was made before verdicts were stored."
            } else {
                or_dash(&f.verdict_why)
            }))
            .wrap(),
        );
        let signs = model::assessment_signs(f);
        if !signs.is_empty() {
            ui.label(RichText::new("Every sign the rules weighed").color(MUTED));
            for line in &signs {
                ui.add(egui::Label::new(line.as_str()).wrap());
            }
        }

        section(ui, "Found in");
        egui::Grid::new("found")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                kv(ui, "Finder", f.finder.clone());
                kv(ui, "Kind", f.kind.clone());
                kv(ui, "Source file", f.source.clone());
                kv(ui, "Row", f.row_number.to_string());
                if let Some(s) = self.sources.iter().find(|s| s.path == f.source) {
                    kv(ui, "Source SHA-256", s.sha256.clone());
                }
                if let Some(w) = row.when {
                    kv(ui, "Time in record", model::format_utc(w));
                }
                if !row.sender.is_empty() {
                    kv(ui, "Sender", row.sender.clone());
                }
            });

        section(ui, "Where in memory");
        egui::Grid::new("where")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                kv(ui, "Physical address", hex_opt(f.physical_address));
                kv(ui, "Virtual address", hex_opt(f.virtual_address));
                kv(ui, "File offset", hex_opt(f.file_offset));
                kv(
                    ui,
                    "LiME range",
                    f.range_index.map(|r| r.to_string()).unwrap_or_default(),
                );
                ui.label(RichText::new("Memory").color(MUTED));
                ui.label(
                    RichText::new(or_dash(&f.memory_label))
                        .color(label_colour(&f.memory_label))
                        .strong(),
                );
                ui.end_row();
                kv(ui, "Temporary", f.temporary.clone());
                kv(ui, "Page class", f.page_class.clone());
                kv(ui, "Page detail", f.page_detail.clone());
                kv(ui, "Basis", f.basis.clone());
            });
        let region = self.region_of(f);
        ui.label(RichText::new(model::where_to_look(f, region)).small());
        ui.label(
            RichText::new(
                "Double-click the row, or press Enter, to see its bytes in the raw view.",
            )
            .small()
            .color(MUTED),
        );
        ui.label(
            RichText::new(
                "Memory label: physical RAM is ordinary RAM; zram is compressed swap held in RAM (the phone using RAM as \
                 swap); page cache is a copy of a file. The label comes only from the RAM map's own rows.",
            )
            .small()
            .color(MUTED),
        );

        if let Some(all) = self.copies.get(&i).filter(|a| a.len() > 1).cloned() {
            section(ui, &format!("Same value in {} places", all.len()));
            let mut go = None;
            egui::ScrollArea::vertical()
                .id_salt("copies")
                .max_height(180.0)
                .show(ui, |ui| {
                    for j in all {
                        let c = &self.rows[j].finding;
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("#{}", c.id)).color(MUTED));
                            match c.physical_address {
                                Some(pa) => {
                                    if ui.small_button(format!("0x{pa:x}")).clicked() {
                                        go = Some((pa, model::byte_length(c).max(16)));
                                    }
                                }
                                None => {
                                    ui.label("no physical address");
                                }
                            }
                            ui.label(RichText::new(or_dash(&c.memory_label)).small());
                        });
                    }
                });
            if let Some((pa, len)) = go {
                self.go_raw_physical(pa, len);
            }
        }

        section(ui, "Process");
        let proc = f
            .pid
            .and_then(|p| self.processes.iter().find(|x| x.pid == Some(p)).cloned());
        egui::Grid::new("proc")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                kv(ui, "PID", f.pid.map(|p| p.to_string()).unwrap_or_default());
                kv(ui, "Process", f.process.clone());
                kv(ui, "App", f.app.clone());
                kv(ui, "Role", f.app_role.clone());
                if let Some(p) = &proc {
                    kv(
                        ui,
                        "Parent PID",
                        p.ppid.map(|v| v.to_string()).unwrap_or_default(),
                    );
                    kv(ui, "UID", p.uid.map(|v| v.to_string()).unwrap_or_default());
                    kv(
                        ui,
                        "Threads",
                        p.threads.map(|v| v.to_string()).unwrap_or_default(),
                    );
                    kv(ui, "State", p.state.clone());
                }
                if let (Some(pid), Some(va)) = (f.pid, f.virtual_address) {
                    let region = self.regions.iter().find(|r| {
                        r.pid == Some(pid)
                            && r.start.is_some_and(|s| s <= va)
                            && r.end.is_some_and(|e| va < e)
                    });
                    if let Some(r) = region {
                        kv(
                            ui,
                            "Mapping",
                            format!(
                                "{} {} {}..{}",
                                r.permissions,
                                or_dash(&r.name),
                                hex_opt(r.start),
                                hex_opt(r.end)
                            ),
                        );
                    }
                }
            });
        if f.pid.is_none() {
            ui.label(
                RichText::new(
                    "No single process: the RAM map does not name exactly one owner for this page.",
                )
                .small()
                .color(MUTED),
            );
        }

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if let Some(pa) = f.physical_address {
                if ui.button("Show in raw data").clicked() {
                    self.go_raw_physical(pa, model::byte_length(f));
                }
            } else if let Some(off) = f.file_offset {
                if ui.button("Show in raw data").clicked() {
                    self.go_raw_offset(off, model::byte_length(f));
                }
            }
            if let Some(pid) = f.pid {
                if ui.button("All from this process").clicked() {
                    self.filter = Filter {
                        pid: Some(pid),
                        ..Filter::default()
                    };
                    self.dirty = true;
                    self.view = View::Findings;
                }
                if ui.button("Open process").clicked() {
                    self.proc_selected = Some(pid);
                    self.view = View::Processes;
                }
            }
        });

        section(ui, "Source row");
        egui::Grid::new("fields")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                for (k, v) in model::fields_of(f) {
                    kv(ui, &k, v);
                }
            });

        if let (Some(img), Some(pa)) = (&self.image, f.physical_address) {
            if let Some(off) = img.offset_of(pa) {
                section(ui, "Bytes at this address");
                let start = off - off % ROW;
                let data = img.bytes();
                for r in 0..6u64 {
                    let a = start + r * ROW;
                    if a >= img.len() {
                        break;
                    }
                    let e = (a + ROW).min(img.len());
                    ui.label(
                        RichText::new(hex::row(a, &data[a as usize..e as usize]))
                            .monospace()
                            .size(11.0),
                    );
                }
            }
        }
    }

    fn hit_details(&mut self, ui: &mut egui::Ui, i: usize) {
        let Some(done) = self.search_done.clone() else {
            return;
        };
        let Some(&hit) = done.hits.get(i) else { return };
        let Some(img) = self.image.clone() else {
            return;
        };
        let physical = img.physical_of(hit.offset);
        let run = physical.and_then(|p| self.bundle.as_ref().and_then(|b| b.page_run_at(p)));
        ui.label(RichText::new("Search match").strong());
        egui::Frame::new()
            .fill(ui.visuals().extreme_bg_color)
            .corner_radius(4.0)
            .inner_margin(8.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.add(
                    egui::Label::new(
                        RichText::new(search::decoded(img.bytes(), hit, done.mode)).monospace(),
                    )
                    .wrap(),
                );
            });
        section(ui, "Where in memory");
        egui::Grid::new("hitwhere")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                kv(
                    ui,
                    "Query",
                    format!("{} ({})", done.query, done.mode.name()),
                );
                kv(ui, "Scope", done.scope.describe());
                kv(ui, "File offset", format!("{:#x}", hit.offset));
                kv(ui, "Length", format!("{} bytes", hit.len));
                kv(ui, "Physical address", hex_opt(physical));
                match &run {
                    Some(r) => {
                        ui.label(RichText::new("Memory").color(MUTED));
                        ui.label(
                            RichText::new(&r.memory_label)
                                .color(label_colour(&r.memory_label))
                                .strong(),
                        );
                        ui.end_row();
                        kv(ui, "Page class", r.class.clone());
                        kv(ui, "Page owner", r.detail.clone());
                        kv(ui, "Page run", format!("{:#x}..{:#x}", r.first, r.end));
                    }
                    None => kv(ui, "Memory", "not in the bundle's RAM map"),
                }
            });
        if ui.button("Show in raw data").clicked() {
            self.go_raw_offset(hit.offset, hit.len);
        }
        section(ui, "Context");
        ui.add(
            egui::Label::new(
                RichText::new(search::preview(img.bytes(), hit.offset, hit.len, 48))
                    .monospace()
                    .size(11.0),
            )
            .wrap(),
        );
    }

    fn run_details(&mut self, ui: &mut egui::Ui, i: usize) {
        let Some(r) = self.runs.get(i).cloned() else {
            return;
        };
        ui.label(RichText::new("Page run").strong());
        egui::Grid::new("run")
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                kv(ui, "First physical", format!("{:#x}", r.first));
                kv(ui, "End (exclusive)", format!("{:#x}", r.end));
                kv(ui, "Size", size_text(r.end.saturating_sub(r.first)));
                kv(ui, "Class", r.class.clone());
                kv(ui, "Detail", r.detail.clone());
                ui.label(RichText::new("Memory").color(MUTED));
                ui.label(
                    RichText::new(&r.memory_label)
                        .color(label_colour(&r.memory_label))
                        .strong(),
                );
                ui.end_row();
            });
        let inside = self
            .rows
            .iter()
            .filter(|x| {
                x.finding
                    .physical_address
                    .is_some_and(|p| r.first <= p && p < r.end)
            })
            .count();
        ui.label(format!("{inside} findings in this run."));
        ui.horizontal_wrapped(|ui| {
            if ui.button("Show in raw data").clicked() {
                self.go_raw_physical(r.first, 1);
            }
            if ui.button("Search these pages by label").clicked() {
                self.search_scope = Scope::Label(r.memory_label.clone());
                self.view = View::Search;
            }
        });
    }
}

type FindSlot = Arc<Mutex<Option<(Option<u64>, u64)>>>;

impl eframe::App for App {
    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();
        // Global keyboard shortcuts (Ctrl+K Command Palette, Ctrl+I Toggle Inspector)
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::K)) {
            self.palette.toggle();
        }
        if ctx.input(|i| i.modifiers.command && i.key_pressed(egui::Key::I)) {
            self.inspector_open = !self.inspector_open;
        }
        self.take_dropped(&ctx);
        if self.message.starts_with("Image mapped read-only; hashing") {
            let h = self
                .image_hash
                .lock()
                .map(|s| s.clone())
                .unwrap_or_default();
            match h.result {
                Some(Ok(_)) => self.message = "Image opened read-only and hashed.".into(),
                Some(Err(e)) => self.message = format!("Image opened but not hashed: {e}"),
                None => ctx.request_repaint_after(std::time::Duration::from_millis(200)),
            }
        }
        self.refresh();
        if self.search_job.is_some() {
            self.poll_search();
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        let title = match &self.bundle {
            Some(b) => format!(
                "Unbreakable Forensics viewer - {}",
                b.meta.get("run_folder").cloned().unwrap_or_default()
            ),
            None => "Unbreakable Forensics viewer".to_string(),
        };
        // Sent only when it changes: every viewport command asks for another frame, so sending
        // it each frame kept the window redrawing all the time.
        if title != self.window_title {
            ctx.send_viewport_cmd(egui::ViewportCommand::Title(title.clone()));
            self.window_title = title;
        }

        egui::Panel::top("top").show(root, |ui| self.top_bar(ui));
        egui::Panel::bottom("status").show(root, |ui| {
            ui.horizontal(|ui| {
                let (short, cut) = help::status_short(&self.message);
                let resp = ui.label(short);
                if cut {
                    resp.on_hover_text(&self.message);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.tags_saved {
                        if ui.small_button("Save tags").clicked() {
                            self.save_tags();
                        }
                        ui.label(RichText::new("tags not saved").color(WARN));
                    }
                    let counts = match self.view {
                        View::KernelCode => Some(kcode::kernel_code_counts(&self.kernel_text_rows)),
                        View::Threats => Some(kcode::threat_counts(
                            &self.kernel_checks,
                            &self.process_indicators,
                        )),
                        View::Sources
                        | View::Rebuild
                        | View::Tools
                        | View::Jobs
                        | View::Raw
                        | View::MemoryMap
                        | View::Hooks
                        | View::Compare
                        | View::Triage
                        | View::Channels => None,
                        _ => Some(format!(
                            "Total: {}  Shown: {}  Tagged: {}",
                            self.rows.len(),
                            self.order.len(),
                            self.tags.len()
                        )),
                    };
                    if let Some(text) = counts {
                        ui.label(RichText::new(text).color(MUTED));
                    }
                });
            });
        });
        egui::Panel::left("tree")
            .resizable(true)
            .default_size(240.0)
            .show(root, |ui| self.left_tree(ui));
        if self.inspector_open {
            egui::Panel::right("details")
                .resizable(true)
                .default_size(350.0)
                .show(root, |ui| self.details(ui));
        }
        egui::CentralPanel::default().show(root, |ui| {
            let name = VIEWS
                .iter()
                .find(|(v, _)| *v == self.view)
                .map(|(_, n)| *n)
                .unwrap_or("");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                info_dot(ui, help::text(name));
                ui.label(RichText::new("About this view").small().color(MUTED));
            });
            match self.view {
                View::Overview => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.overview(ui));
                }
                View::Findings => self.findings(ui),
                View::Messages => self.messages(ui),
                View::Timeline => self.timeline(ui),
                View::Map => self.map_view(ui),
                View::Processes => self.processes_view(ui),
                View::Threats => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.threats_view(ui));
                }
                View::KernelCode => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.kernel_code_view(ui));
                }
                View::Triage => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.process_triage_view(ui));
                }
                View::Compare => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.compare_runs_view(ui));
                }
                View::Hooks => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.hook_triage_view(ui));
                }
                View::Channels => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.channels_view(ui));
                }
                View::MemoryMap => self.memory_map(ui),
                View::Search => self.search_view(ui),
                View::Raw => self.raw(ui),
                View::Phone => self.phone_view(ui),
                View::Images => self.images(ui),
                View::Passwords => self.passwords_view(ui),
                View::Linked => self.linked_view(ui),
                View::Sources => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.sources_view(ui));
                }
                View::Rebuild => self.rebuild_view(ui),
                View::Tools => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.tools_view(ui));
                }
                View::Jobs => {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| self.jobs_view(ui));
                }
            }
        });
        if let Some(action) = self.palette.show(&ctx, &self.discovered) {
            self.apply_palette_action(action);
        }
    }
}

/// Apply the dark forensic theme on startup; the viewer has no light mode.
pub fn style(ctx: &egui::Context) {
    theme::apply_theme(ctx);
}

fn open_in_os(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("cmd")
            .args(["/C", "start", ""])
            .arg(path)
            .spawn()?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(path).spawn()?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open").arg(path).spawn()?;
    }
    Ok(())
}
