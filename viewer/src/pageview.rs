//! View 2 of the memory views: the page explorer, down to every page.
//!
//! It starts from the address-order map of squares (each a power-of-two number of MiB, so the
//! whole RAM map fits in at most `MAX_SQUARES`), as the run report's map does. Opening a square
//! shows one cell per page, coloured by what the kernel used it for; a cell opens the page: its
//! physical address, its offset in the image, the owner group, the kernel's record for it, the
//! candidates inside it and its bytes in hex. The page size comes from the RAM map's own counts,
//! so a 16 KiB capture gets cells of 16 KiB. Choosing an owner group (view 1) lights only that
//! group's pages and shades each square by how much of it the group holds.
//!
//! Pages no run covers are "not explained"; nothing is guessed for them.

use crate::bundle::PageRun;
use crate::hex;
use crate::image::Image;
use crate::memview::{self, Group, NOT_EXPLAINED};
use crate::model::Row;
use eframe::egui::{self, Color32, Rect, Sense, Stroke, Vec2};
use std::collections::BTreeMap;

pub const MAX_SQUARES: u64 = 320;
pub const MIB: u64 = 1024 * 1024;
pub const DEFAULT_PAGE: u64 = 4096;
/// Cells in one row of an open square.
pub const CELL_COLUMNS: usize = 128;
/// The most pages of one square the explorer opens page by page (4 GiB of 4 KiB pages). A square
/// of a real capture holds far fewer; the addresses come from the bundle, so they are not trusted.
pub const MAX_CELLS: usize = 1 << 20;

/// True when the square `lo..hi` holds more pages than the explorer opens page by page.
pub fn too_many_pages(lo: u64, hi: u64, page: u64) -> bool {
    hi.saturating_sub(lo) / page.max(1) > MAX_CELLS as u64
}

/// The page size the RAM map counted in: bytes over pages of the first run that has both, when it
/// is a power of two; 4 KiB otherwise.
pub fn page_size(runs: &[PageRun]) -> u64 {
    runs.iter()
        .find(|r| r.pages > 0 && r.end > r.first)
        .map(|r| (r.end - r.first) / r.pages)
        .filter(|p| p.is_power_of_two() && *p >= 1024)
        .unwrap_or(DEFAULT_PAGE)
}

/// The squares over the RAM map's addresses: first address (MiB aligned), bytes per square, count.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Squares {
    pub first: u64,
    pub size: u64,
    pub count: usize,
}

impl Squares {
    pub fn range(&self, i: usize) -> (u64, u64) {
        let lo = self
            .first
            .saturating_add((i as u64).saturating_mul(self.size));
        (lo, lo.saturating_add(self.size))
    }
}

pub fn squares(runs: &[PageRun]) -> Option<Squares> {
    let lo = runs.iter().map(|r| r.first).min()? / MIB * MIB;
    let hi = runs.iter().map(|r| r.end).max()?;
    if hi <= lo {
        return None;
    }
    let mut size = MIB;
    while (hi - lo).div_ceil(size) > MAX_SQUARES {
        size *= 2;
    }
    Some(Squares {
        first: lo,
        size,
        count: (hi - lo).div_ceil(size) as usize,
    })
}

/// What one square holds: bytes by page class and by owner group (runs only; gaps are left out).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Summary {
    pub classes: BTreeMap<String, u64>,
    pub groups: BTreeMap<String, u64>,
}

impl Summary {
    pub fn main_class(&self) -> Option<&str> {
        self.classes
            .iter()
            .max_by_key(|(_, n)| **n)
            .map(|(c, _)| c.as_str())
    }
}

pub fn summaries(runs: &[PageRun], sq: &Squares) -> Vec<Summary> {
    let mut out = vec![Summary::default(); sq.count];
    for r in runs {
        if r.end <= r.first || r.first < sq.first {
            continue;
        }
        let group = memview::owner_group(&r.class, &r.detail);
        let mut i = ((r.first - sq.first) / sq.size) as usize;
        while i < sq.count {
            let (lo, hi) = sq.range(i);
            if lo >= r.end {
                break;
            }
            let n = r.end.min(hi) - r.first.max(lo);
            let class = out[i].classes.entry(r.class.clone()).or_insert(0);
            *class = class.saturating_add(n);
            let held = out[i].groups.entry(group.clone()).or_insert(0);
            *held = held.saturating_add(n);
            i += 1;
        }
    }
    out
}

/// One page of an open square: its physical address, the kernel's class ("" when no run covers
/// it) and its owner group.
#[derive(Debug, Clone, PartialEq)]
pub struct PageCell {
    pub address: u64,
    pub class: String,
    pub group: String,
}

/// The pages of the square `lo..hi`, at most `MAX_CELLS` of them (see `too_many_pages`).
pub fn cells(runs: &[PageRun], lo: u64, hi: u64, page: u64) -> Vec<PageCell> {
    let page = page.max(1);
    let count = (hi.saturating_sub(lo) / page).min(MAX_CELLS as u64) as usize;
    let mut out = Vec::with_capacity(count);
    let mut a = lo;
    while a < hi && out.len() < MAX_CELLS {
        let (class, group) = match memview::run_at(runs, a) {
            Some(r) => (r.class.clone(), memview::owner_group(&r.class, &r.detail)),
            None => (String::new(), NOT_EXPLAINED.to_string()),
        };
        out.push(PageCell {
            address: a,
            class,
            group,
        });
        // The last page of the address space has no next page.
        let Some(next) = a.checked_add(page) else {
            break;
        };
        a = next;
    }
    out
}

/// Everything the explorer says about one page.
#[derive(Debug, Clone, PartialEq)]
pub struct PageInfo {
    pub physical: u64,
    pub offset: Option<u64>,
    pub class: String,
    pub group: String,
    pub detail: String,
    /// "finder at 0x...", for every candidate whose address is in the page.
    pub candidates: Vec<String>,
}

pub fn page_info(
    runs: &[PageRun],
    rows: &[Row],
    physical: u64,
    page: u64,
    image: Option<&Image>,
) -> PageInfo {
    let run = memview::run_at(runs, physical);
    let candidates = rows
        .iter()
        .filter_map(|r| {
            let pa = r.finding.physical_address?;
            (physical <= pa && pa - physical < page)
                .then(|| format!("{} at {pa:#x}", r.finding.finder))
        })
        .collect();
    PageInfo {
        physical,
        offset: image.and_then(|i| i.offset_of(physical)),
        class: run.map(|r| r.class.clone()).unwrap_or_default(),
        group: run
            .map(|r| memview::owner_group(&r.class, &r.detail))
            .unwrap_or_else(|| NOT_EXPLAINED.to_string()),
        detail: run.map(|r| r.detail.clone()).unwrap_or_default(),
        candidates,
    }
}

/// The lines the page panel shows, in order.
pub fn page_lines(info: &PageInfo, page: u64) -> Vec<String> {
    let none = |s: &str| {
        if s.is_empty() {
            NOT_EXPLAINED.to_string()
        } else {
            s.to_string()
        }
    };
    vec![
        format!(
            "Physical address: {:#x} to {:#x}",
            info.physical,
            info.physical.saturating_add(page.saturating_sub(1))
        ),
        match info.offset {
            Some(o) => format!("Offset in the image: {o:#x}"),
            None => "Offset in the image: not in the open image (open the image to see the bytes)"
                .into(),
        },
        format!("What the kernel used it for: {}", none(&info.class)),
        format!("Owner group: {}", info.group),
        format!("The kernel's record: {}", none(&info.detail)),
        "Address in the owning process: not recorded in the RAM map's page runs".into(),
        if info.candidates.is_empty() {
            "Candidates in this page: none".into()
        } else {
            format!(
                "Candidates in this page ({}): {}",
                info.candidates.len(),
                info.candidates.join(", ")
            )
        },
    ]
}

/// The two memory views' shared state: the tab, the chosen group, square and page, and caches.
#[derive(Default)]
pub struct State {
    /// 0 the page runs table, 1 where the memory went, 2 the page explorer.
    pub tab: usize,
    pub group: Option<String>,
    pub square: Option<usize>,
    pub page: Option<u64>,
    cached_for: Option<(usize, usize)>,
    groups: Vec<Group>,
    squares: Option<Squares>,
    summaries: Vec<Summary>,
    cells: Option<(usize, Vec<PageCell>)>,
}

impl State {
    fn refresh(&mut self, runs: &[PageRun], rows: &[Row]) {
        let key = (runs.len(), rows.len());
        if self.cached_for != Some(key) {
            self.groups = memview::groups(runs, rows);
            self.squares = squares(runs);
            self.summaries = self
                .squares
                .map(|sq| summaries(runs, &sq))
                .unwrap_or_default();
            self.cells = None;
            self.cached_for = Some(key);
        }
    }
}

/// View 1: the treemap, with a line per group under it.
pub fn where_ui(ui: &mut egui::Ui, st: &mut State, runs: &[PageRun], rows: &[Row]) {
    st.refresh(runs, rows);
    ui.label(egui::RichText::new(memview::NOTE).small());
    if let Some(name) = memview::treemap_ui(ui, &st.groups, st.group.as_deref()) {
        st.group = if st.group.as_deref() == Some(&name) {
            None
        } else {
            Some(name)
        };
    }
    if st.group.is_some()
        && ui
            .button("Show this group's pages in the page explorer")
            .clicked()
    {
        st.tab = 2;
    }
    for g in &st.groups {
        let chosen = st.group.as_deref() == Some(&g.name);
        if ui.selectable_label(chosen, memview::caption(g)).clicked() {
            st.group = if chosen { None } else { Some(g.name.clone()) };
        }
    }
}

/// The share of a square a group holds, for the shading, and the words for the total.
pub fn group_total(summaries: &[Summary], group: &str) -> (u64, usize) {
    summaries
        .iter()
        .fold((0, 0), |(bytes, n), s| match s.groups.get(group) {
            Some(b) if *b > 0 => (bytes.saturating_add(*b), n + 1),
            _ => (bytes, n),
        })
}

/// View 2: squares, the open square's pages and the open page.
pub fn explorer_ui(
    ui: &mut egui::Ui,
    st: &mut State,
    runs: &[PageRun],
    rows: &[Row],
    image: Option<&Image>,
    colour: &dyn Fn(&str) -> Color32,
) {
    st.refresh(runs, rows);
    let Some(sq) = st.squares else {
        ui.label("The RAM map has no page runs to explore.");
        return;
    };
    let page = page_size(runs);
    ui.horizontal(|ui| {
        ui.label("Light up one owner group:");
        egui::ComboBox::from_id_salt("memgroup")
            .selected_text(st.group.clone().unwrap_or_else(|| "none".into()))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut st.group, None, "none");
                for g in &st.groups {
                    ui.selectable_value(&mut st.group, Some(g.name.clone()), &g.name);
                }
            });
    });
    if let Some(g) = &st.group {
        let (bytes, n) = group_total(&st.summaries, g);
        ui.label(format!(
            "{g}: {} in {n} of {} squares. A square's brightness is the share of it this group holds.",
            memview::size_text(bytes),
            sq.count
        ));
    }
    ui.label(
        egui::RichText::new(format!(
            "{} squares of {} in address order, pages of {}. A square's colour is the kernel's most common use of \
             its pages; a colour summarises page counts. Click a square for its pages.",
            sq.count,
            memview::size_text(sq.size),
            memview::size_text(page)
        ))
        .small(),
    );

    // The squares.
    let pitch = 16.0;
    let columns = ((ui.available_width() / pitch).floor() as usize).max(1);
    let lines = sq.count.div_ceil(columns);
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(columns as f32 * pitch, lines as f32 * pitch),
        Sense::click(),
    );
    let p = ui.painter_at(rect);
    for (i, s) in st.summaries.iter().enumerate() {
        let at =
            rect.left_top() + Vec2::new((i % columns) as f32 * pitch, (i / columns) as f32 * pitch);
        let r = Rect::from_min_size(at, Vec2::splat(pitch - 1.0));
        let fill = match &st.group {
            Some(g) => {
                let share = *s.groups.get(g).unwrap_or(&0) as f32 / sq.size as f32;
                Color32::from_rgb(40, 40, 44).lerp_to_gamma(Color32::from_rgb(240, 200, 90), share)
            }
            None => s
                .main_class()
                .map(colour)
                .unwrap_or(Color32::from_rgb(30, 30, 32)),
        };
        p.rect_filled(r, 1.0, fill);
        if st.square == Some(i) {
            p.rect_stroke(
                r,
                1.0,
                Stroke::new(2.0, Color32::WHITE),
                egui::StrokeKind::Inside,
            );
        }
    }
    if let Some(pos) = resp.hover_pos() {
        let i = ((pos.y - rect.top()) / pitch) as usize * columns
            + ((pos.x - rect.left()) / pitch) as usize;
        if let Some(s) = st.summaries.get(i) {
            let (lo, hi) = sq.range(i);
            let held: Vec<String> = s
                .groups
                .iter()
                .map(|(g, b)| format!("{g} {}", memview::size_text(*b)))
                .collect();
            if resp.clicked() {
                st.square = Some(i);
                st.page = None;
            }
            resp.on_hover_text(format!(
                "Square {} of {}: {lo:#x} to {:#x}. {}",
                i + 1,
                sq.count,
                hi - 1,
                if held.is_empty() {
                    "No page run covers it: not explained.".into()
                } else {
                    held.join(", ")
                }
            ));
        }
    }

    // The open square's pages.
    let Some(i) = st.square.filter(|i| *i < sq.count) else {
        return;
    };
    let (lo, hi) = sq.range(i);
    if too_many_pages(lo, hi, page) {
        ui.add_space(6.0);
        ui.label(format!(
            "Square {}: {lo:#x} to {:#x}. It holds more than {MAX_CELLS} pages, which is too many \
             to open page by page.",
            i + 1,
            hi - 1
        ));
        return;
    }
    if st.cells.as_ref().map(|(n, _)| *n) != Some(i) {
        st.cells = Some((i, cells(runs, lo, hi, page)));
    }
    let Some((_, cs)) = &st.cells else { return };
    ui.add_space(6.0);
    ui.label(format!(
        "Square {}: {} pages, {lo:#x} to {:#x}. Click a page for its record and bytes.",
        i + 1,
        cs.len(),
        hi - 1
    ));
    let cell = (ui.available_width() / CELL_COLUMNS as f32)
        .floor()
        .max(2.0);
    let (rect, resp) = ui.allocate_exact_size(
        Vec2::new(
            cell * CELL_COLUMNS as f32,
            cell * cs.len().div_ceil(CELL_COLUMNS) as f32,
        ),
        Sense::click(),
    );
    let p = ui.painter_at(rect);
    for (k, c) in cs.iter().enumerate() {
        let at = rect.left_top()
            + Vec2::new(
                (k % CELL_COLUMNS) as f32 * cell,
                (k / CELL_COLUMNS) as f32 * cell,
            );
        let mut fill = if c.class.is_empty() {
            memview::group_colour(NOT_EXPLAINED, 0)
        } else {
            colour(&c.class)
        };
        if st.group.as_ref().is_some_and(|g| *g != c.group) {
            fill = fill.gamma_multiply(0.15);
        }
        p.rect_filled(
            Rect::from_min_size(at, Vec2::splat((cell - 0.5).max(1.0))),
            0.0,
            fill,
        );
        if st.page == Some(c.address) {
            p.rect_stroke(
                Rect::from_min_size(at, Vec2::splat(cell)),
                0.0,
                Stroke::new(1.5, Color32::WHITE),
                egui::StrokeKind::Inside,
            );
        }
    }
    if let Some(pos) = resp.hover_pos() {
        let k = ((pos.y - rect.top()) / cell) as usize * CELL_COLUMNS
            + ((pos.x - rect.left()) / cell) as usize;
        if let Some(c) = cs.get(k) {
            if resp.clicked() {
                st.page = Some(c.address);
            }
            resp.on_hover_text(format!(
                "{:#x}: {} ({})",
                c.address,
                if c.class.is_empty() {
                    NOT_EXPLAINED
                } else {
                    &c.class
                },
                c.group
            ));
        }
    }

    // The open page.
    let Some(pa) = st.page else { return };
    let info = page_info(runs, rows, pa, page, image);
    ui.add_space(6.0);
    for line in page_lines(&info, page) {
        ui.label(line);
    }
    let (Some(img), Some(off)) = (image, info.offset) else {
        return;
    };
    let bytes = img.bytes();
    let start = off as usize;
    let end = (off + page).min(img.len()) as usize;
    let lines = (end - start).div_ceil(hex::ROW as usize);
    let h = egui::TextStyle::Monospace.resolve(ui.style()).size + 2.0;
    egui::ScrollArea::vertical()
        .id_salt("pagebytes")
        .max_height(320.0)
        .show_rows(ui, h, lines, |ui, range| {
            for l in range {
                let a = start + l * hex::ROW as usize;
                let b = (a + hex::ROW as usize).min(end);
                ui.monospace(hex::row(a as u64, &bytes[a..b]));
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::Finding;

    fn run(first: u64, end: u64, class: &str, detail: &str, page: u64) -> PageRun {
        PageRun {
            first,
            end,
            class: class.into(),
            detail: detail.into(),
            memory_label: String::new(),
            pages: (end - first) / page,
        }
    }

    /// Planted page uses in the second MiB, with a gap of two pages no run covers.
    fn planted() -> Vec<PageRun> {
        vec![
            run(
                0x100000,
                0x103000,
                "anon",
                "4242 com.android.messaging",
                4096,
            ),
            run(0x103000, 0x104000, "file", "/data/app/base.apk", 4096),
            run(0x106000, 0x108000, "slab", "kmalloc-256", 4096),
            run(
                0x108000,
                0x109000,
                "anon",
                "4242 com.android.messaging",
                4096,
            ),
        ]
    }

    #[test]
    fn page_size_comes_from_the_ram_map() {
        assert_eq!(page_size(&planted()), 4096);
        assert_eq!(
            page_size(&[run(0, 0x10000, "anon", "1 init", 16384)]),
            16384
        );
        assert_eq!(page_size(&[]), DEFAULT_PAGE);
    }

    #[test]
    fn squares_cover_the_map_in_at_most_320() {
        let sq = squares(&planted()).unwrap();
        assert_eq!(
            sq,
            Squares {
                first: 0x100000,
                size: MIB,
                count: 1
            }
        );
        let big = [run(0, 6 << 30, "anon", "1 init", 4096)];
        let sq = squares(&big).unwrap();
        assert_eq!(sq.size, 32 * MIB);
        assert_eq!(sq.count, 192);
        assert!(squares(&[]).is_none());
    }

    #[test]
    fn cells_equal_the_planted_page_uses_page_for_page() {
        let cs = cells(&planted(), 0x100000, 0x10a000, 4096);
        let got: Vec<&str> = cs.iter().map(|c| c.class.as_str()).collect();
        assert_eq!(
            got,
            vec!["anon", "anon", "anon", "file", "", "", "slab", "slab", "anon", ""]
        );
        assert_eq!(cs[4].group, NOT_EXPLAINED);
        assert_eq!(cs[3].group, "file cache and shared memory");
        assert_eq!(cs[9].address, 0x109000);
        let lit: Vec<u64> = cs
            .iter()
            .filter(|c| c.group == "process 4242 com.android.messaging")
            .map(|c| c.address)
            .collect();
        assert_eq!(lit, vec![0x100000, 0x101000, 0x102000, 0x108000]);
        assert_eq!(cells(&planted(), 0x100000, 0x108000, 16384).len(), 2);
    }

    #[test]
    fn square_summaries_hold_each_group_and_the_total_in_words() {
        let sq = squares(&planted()).unwrap();
        let s = summaries(&planted(), &sq);
        assert_eq!(
            s[0].groups.get("process 4242 com.android.messaging"),
            Some(&0x4000)
        );
        assert_eq!(s[0].main_class(), Some("anon"));
        assert_eq!(
            group_total(&s, "process 4242 com.android.messaging"),
            (0x4000, 1)
        );
        assert_eq!(group_total(&s, "compressed swap"), (0, 0));
        // A run across two squares is split between them.
        let runs = [run(0x180000, 0x280000, "file", "a", 4096)];
        let sq = Squares {
            first: 0x100000,
            size: MIB,
            count: 2,
        };
        let s = summaries(&runs, &sq);
        assert_eq!(s[0].classes["file"], 0x80000);
        assert_eq!(s[1].classes["file"], 0x80000);
    }

    #[test]
    fn a_page_shows_its_record_candidates_and_unknowns() {
        let rows = crate::model::rows(vec![
            Finding {
                finder: "sms".into(),
                physical_address: Some(0x100010),
                ..Finding::default()
            },
            Finding {
                finder: "wifi".into(),
                physical_address: Some(0x101000),
                ..Finding::default()
            },
        ]);
        let info = page_info(&planted(), &rows, 0x100000, 4096, None);
        assert_eq!(info.group, "process 4242 com.android.messaging");
        assert_eq!(info.candidates, vec!["sms at 0x100010".to_string()]);
        let lines = page_lines(&info, 4096);
        assert_eq!(lines[0], "Physical address: 0x100000 to 0x100fff");
        assert!(lines[1].contains("not in the open image"));
        assert!(lines[5].contains("not recorded"));
        let gap = page_info(&planted(), &rows, 0x104000, 4096, None);
        assert_eq!(gap.group, NOT_EXPLAINED);
        let lines = page_lines(&gap, 4096);
        assert_eq!(lines[2], "What the kernel used it for: not explained");
        assert_eq!(lines[6], "Candidates in this page: none");
    }

    #[test]
    fn a_page_in_the_open_image_has_its_offset() {
        let mut data = Vec::new();
        data.extend_from_slice(&crate::image::LIME_MAGIC.to_le_bytes());
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&0x100000u64.to_le_bytes());
        data.extend_from_slice(&0x101fffu64.to_le_bytes());
        data.extend_from_slice(&[0u8; 8]);
        data.extend(vec![0x41u8; 0x2000]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("planted.lime");
        std::fs::write(&path, &data).unwrap();
        let img = Image::open(&path).unwrap();
        let info = page_info(&planted(), &[], 0x101000, 4096, Some(&img));
        assert_eq!(info.offset, Some(32 + 0x1000));
        assert_eq!(page_lines(&info, 4096)[1], "Offset in the image: 0x1020");
    }
}
