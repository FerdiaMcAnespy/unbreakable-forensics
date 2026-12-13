//! View 1 of the memory views: where the memory went, as a treemap of owner groups.
//!
//! Each group is an owner the kernel's own page records name in the RAM map's page runs: a
//! process by its ID and name, memory more than one process maps, the file cache, compressed swap,
//! the kernel, free memory. Groups are owners, never kinds of data. The finders' candidates are
//! counted inside the group whose page holds them; they never size a group. Pages the records do
//! not explain are their own group, "not explained". The run report's table
//! (`report_rammap.owner_group`) uses the same rule and names; a Python test checks the names.
//!
//! The treemap is laid out here, with no extra crate: the groups, largest first, are split into
//! two halves of about equal size, the rectangle is cut across its longer side in that ratio,
//! and each half is laid out again the same way.

use crate::bundle::PageRun;
use crate::model::Row;
use eframe::egui::{self, Color32, Rect, Sense, Stroke, Vec2};
use std::collections::BTreeMap;

pub const NOT_EXPLAINED: &str = "not explained";
pub const SHARED: &str = "shared by more than one process";
pub const NOTE: &str = "Each rectangle is an owner the kernel's own page records name, sized by the pages it held \
when the image was taken. Groups are owners, not kinds of data; candidates are counted in the group whose page holds \
them, which does not show which app wrote them. A colour tells groups apart; it is not proof of what a person did.";

/// "PID name": the RAM map names exactly one process.
fn one_process(detail: &str) -> bool {
    match detail.split_once(' ') {
        Some((pid, rest)) => {
            !pid.is_empty()
                && pid.bytes().all(|b| b.is_ascii_digit())
                && rest.chars().next().is_some_and(|c| !c.is_whitespace())
                && !shared(detail)
        }
        None => false,
    }
}

/// "PID name and N more": the RAM map names more than one process.
fn shared(detail: &str) -> bool {
    detail
        .strip_suffix(" more")
        .and_then(|d| d.rsplit_once(" and "))
        .is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The owner group of a page run, from the kernel's records only.
pub fn owner_group(class: &str, detail: &str) -> String {
    let name = match class {
        "anon" | "ksm" | "kernel_user_mapped" => {
            if one_process(detail) {
                return format!("process {detail}");
            }
            if shared(detail) {
                SHARED
            } else {
                NOT_EXPLAINED
            }
        }
        "file" | "shmem" => "file cache and shared memory",
        "zsmalloc" => "compressed swap",
        "free_buddy" | "free_unlisted" => "free memory",
        "slab" | "page_table" | "kernel_image" | "kernel_compound" | "vmalloc"
        | "movable_other" => "kernel",
        "reserved" | "offline_or_guard" => "reserved or offline",
        _ => NOT_EXPLAINED,
    };
    name.to_string()
}

/// The page run that holds a physical address; the runs are in address order.
pub fn run_at(runs: &[PageRun], address: u64) -> Option<&PageRun> {
    let i = runs.partition_point(|r| r.end <= address);
    runs.get(i).filter(|r| r.first <= address)
}

/// The owner group of the page at a physical address; "not explained" outside every run.
pub fn group_at(runs: &[PageRun], address: u64) -> String {
    run_at(runs, address)
        .map(|r| owner_group(&r.class, &r.detail))
        .unwrap_or_else(|| NOT_EXPLAINED.to_string())
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Group {
    pub name: String,
    pub bytes: u64,
    /// Candidates in the group's pages, by finder.
    pub found: BTreeMap<String, usize>,
}

/// Every owner group with its bytes and the candidates in its pages, the largest first.
pub fn groups(runs: &[PageRun], rows: &[Row]) -> Vec<Group> {
    let mut by: BTreeMap<String, Group> = BTreeMap::new();
    for r in runs {
        let name = owner_group(&r.class, &r.detail);
        let g = by.entry(name.clone()).or_insert_with(|| Group {
            name,
            ..Group::default()
        });
        g.bytes = g.bytes.saturating_add(r.end.saturating_sub(r.first));
    }
    for row in rows {
        if let Some(pa) = row.finding.physical_address {
            let name = group_at(runs, pa);
            let g = by.entry(name.clone()).or_insert_with(|| Group {
                name,
                ..Group::default()
            });
            *g.found.entry(row.finding.finder.clone()).or_insert(0) += 1;
        }
    }
    let mut out: Vec<Group> = by.into_values().collect();
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.name.cmp(&b.name)));
    out
}

pub fn size_text(bytes: u64) -> String {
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

/// "the group: 180.0 MiB, 23 sms candidates", counts only.
pub fn caption(g: &Group) -> String {
    let found: Vec<String> = g
        .found
        .iter()
        .map(|(k, n)| format!("{n} {k} candidate{}", if *n == 1 { "" } else { "s" }))
        .collect();
    let found = if found.is_empty() {
        "no candidates".to_string()
    } else {
        found.join(", ")
    };
    format!("{}: {}, {found}", g.name, size_text(g.bytes))
}

/// A rectangle as (x, y, width, height).
pub type Cell = [f32; 4];

/// The treemap: one rectangle per size, in the same order, each with an area in proportion to
/// its size and together filling `area`. Sizes of zero get rectangles of no area.
pub fn layout(sizes: &[u64], area: Cell) -> Vec<Cell> {
    let mut out = vec![[area[0], area[1], 0.0, 0.0]; sizes.len()];
    let items: Vec<(usize, u64)> = sizes
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, s)| *s > 0)
        .collect();
    split(&items, area, &mut out);
    out
}

fn split(items: &[(usize, u64)], area: Cell, out: &mut [Cell]) {
    match items {
        [] => {}
        [(i, _)] => out[*i] = area,
        _ => {
            // u128: the sizes come from the bundle and their sum may not fit 64 bits.
            let total: u128 = items.iter().map(|(_, s)| u128::from(*s)).sum();
            // The cut that leaves the two halves closest to equal, with at least one item in each.
            let mut left = 0u128;
            let mut best = (u128::MAX, 1usize, 0u128);
            for k in 1..items.len() {
                left += u128::from(items[k - 1].1);
                let gap = left.abs_diff(total - left);
                if gap < best.0 {
                    best = (gap, k, left);
                }
            }
            let (_, k, left) = best;
            let share = left as f64 / total as f64;
            let [x, y, w, h] = area;
            let (a, b) = if w >= h {
                let cut = (w as f64 * share) as f32;
                ([x, y, cut, h], [x + cut, y, w - cut, h])
            } else {
                let cut = (h as f64 * share) as f32;
                ([x, y, w, cut], [x, y + cut, w, h - cut])
            };
            split(&items[..k], a, out);
            split(&items[k..], b, out);
        }
    }
}

/// A colour per group, so groups can be told apart: by the kind of owner, processes in turn.
pub fn group_colour(name: &str, index: usize) -> Color32 {
    const PROCESS: [Color32; 4] = [
        Color32::from_rgb(70, 150, 220),
        Color32::from_rgb(90, 120, 200),
        Color32::from_rgb(60, 170, 190),
        Color32::from_rgb(110, 140, 230),
    ];
    match name {
        NOT_EXPLAINED => Color32::from_rgb(200, 160, 70),
        SHARED => Color32::from_rgb(80, 200, 200),
        "file cache and shared memory" => Color32::from_rgb(120, 180, 110),
        "compressed swap" => Color32::from_rgb(170, 110, 220),
        "free memory" => Color32::from_rgb(70, 70, 75),
        "kernel" => Color32::from_rgb(220, 130, 70),
        "reserved or offline" => Color32::from_rgb(110, 110, 110),
        _ => PROCESS[index % PROCESS.len()],
    }
}

/// Draws the treemap and returns the group clicked, if any. `chosen` is outlined.
pub fn treemap_ui(ui: &mut egui::Ui, groups: &[Group], chosen: Option<&str>) -> Option<String> {
    let width = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 320.0), Sense::click());
    let p = ui.painter_at(rect);
    let sizes: Vec<u64> = groups.iter().map(|g| g.bytes).collect();
    let cells = layout(
        &sizes,
        [rect.left(), rect.top(), rect.width(), rect.height()],
    );
    let mut clicked = None;
    for (i, (g, c)) in groups.iter().zip(&cells).enumerate() {
        if c[2] <= 0.0 || c[3] <= 0.0 {
            continue;
        }
        let r = Rect::from_min_size(egui::pos2(c[0], c[1]), Vec2::new(c[2], c[3]));
        let mut fill = group_colour(&g.name, i);
        if chosen.is_some_and(|n| n != g.name) {
            fill = fill.gamma_multiply(0.35);
        }
        p.rect_filled(r.shrink(0.5), 0.0, fill);
        if chosen == Some(g.name.as_str()) {
            p.rect_stroke(
                r.shrink(1.0),
                0.0,
                Stroke::new(2.0, Color32::WHITE),
                egui::StrokeKind::Inside,
            );
        }
        if r.width() > 70.0 && r.height() > 18.0 {
            let text = format!("{} {}", g.name, size_text(g.bytes));
            p.with_clip_rect(r).text(
                r.left_top() + Vec2::new(4.0, 3.0),
                egui::Align2::LEFT_TOP,
                text,
                egui::FontId::proportional(11.0),
                Color32::BLACK,
            );
        }
        if let Some(pos) = resp.hover_pos() {
            if r.contains(pos) {
                if resp.clicked() {
                    clicked = Some(g.name.clone());
                }
                resp.clone().on_hover_text(caption(g));
            }
        }
    }
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::Finding;

    fn run(first: u64, end: u64, class: &str, detail: &str) -> PageRun {
        PageRun {
            first,
            end,
            class: class.into(),
            detail: detail.into(),
            memory_label: String::new(),
            pages: (end - first) / 4096,
        }
    }

    fn found(finder: &str, at: u64) -> Row {
        crate::model::rows(vec![Finding {
            finder: finder.into(),
            physical_address: Some(at),
            ..Finding::default()
        }])
        .remove(0)
    }

    /// Planted page uses: two processes, the file cache, free memory, an unexplained kernel page
    /// and anonymous memory no process maps.
    fn planted() -> Vec<PageRun> {
        vec![
            run(0x10000, 0x15000, "anon", "4242 com.android.messaging"),
            run(0x15000, 0x18000, "file", "/data/app/base.apk"),
            run(0x18000, 0x1a000, "anon", "5150 com.whatsapp"),
            run(0x1a000, 0x1e000, "free_buddy", ""),
            run(0x1e000, 0x20000, "kernel_other", ""),
            run(0x20000, 0x21000, "anon", "4242 com.android.messaging"),
            run(0x21000, 0x22000, "anon", "not mapped by any process"),
        ]
    }

    #[test]
    fn group_sizes_equal_the_planted_page_uses() {
        let g = groups(&planted(), &[]);
        let pages: Vec<(&str, u64)> = g
            .iter()
            .map(|g| (g.name.as_str(), g.bytes / 4096))
            .collect();
        assert_eq!(
            pages,
            vec![
                ("process 4242 com.android.messaging", 6),
                ("free memory", 4),
                ("file cache and shared memory", 3),
                ("not explained", 3),
                ("process 5150 com.whatsapp", 2),
            ]
        );
        assert!(g.iter().all(|g| g.found.is_empty()));
    }

    #[test]
    fn candidates_count_in_the_group_whose_page_holds_them() {
        let rows = vec![
            found("sms", 0x10010),
            found("sms", 0x20ff0),
            found("wifi", 0x21008),
            found("wifi", 0x900000),
        ];
        let g = groups(&planted(), &rows);
        let messaging = g
            .iter()
            .find(|g| g.name.starts_with("process 4242"))
            .unwrap();
        assert_eq!(messaging.found.get("sms"), Some(&2));
        let unexplained = g.iter().find(|g| g.name == NOT_EXPLAINED).unwrap();
        assert_eq!(unexplained.found.get("wifi"), Some(&2));
        assert_eq!(unexplained.bytes, 3 * 4096);
        assert_eq!(
            caption(messaging),
            "process 4242 com.android.messaging: 24.0 KiB, 2 sms candidates"
        );
    }

    #[test]
    fn group_names_are_owners_and_unexplained_pages_stay_their_own_group() {
        assert_eq!(
            owner_group("anon", "77 surfaceflinger"),
            "process 77 surfaceflinger"
        );
        assert_eq!(
            owner_group("kernel_user_mapped", "77 a b"),
            "process 77 a b"
        );
        assert_eq!(owner_group("anon", "77 a and 2 more"), SHARED);
        assert_eq!(
            owner_group("anon", "not mapped by any process"),
            NOT_EXPLAINED
        );
        assert_eq!(owner_group("anon", ""), NOT_EXPLAINED);
        assert_eq!(owner_group("kernel_other", ""), NOT_EXPLAINED);
        assert_eq!(owner_group("struct_page_unreadable", ""), NOT_EXPLAINED);
        assert_eq!(owner_group("", ""), NOT_EXPLAINED);
        assert_eq!(owner_group("zsmalloc", "zsmalloc_mops"), "compressed swap");
        assert_eq!(group_at(&planted(), 0x5000), NOT_EXPLAINED);
        for word in [
            "message", "sms", "password", "location", "photo", "keyboard",
        ] {
            for class in [
                "file",
                "shmem",
                "zsmalloc",
                "free_buddy",
                "slab",
                "reserved",
                "kernel_other",
            ] {
                assert!(!owner_group(class, "").contains(word));
            }
        }
    }

    #[test]
    fn treemap_areas_follow_the_sizes_and_fill_the_area() {
        let sizes = [600u64, 250, 100, 40, 10, 0];
        let cells = layout(&sizes, [0.0, 0.0, 400.0, 200.0]);
        let total: u64 = sizes.iter().sum();
        for (s, c) in sizes.iter().zip(&cells) {
            let want = 400.0 * 200.0 * *s as f32 / total as f32;
            assert!((c[2] * c[3] - want).abs() < 1.0, "{s}: {c:?}");
            assert!(c[0] >= 0.0 && c[1] >= 0.0 && c[0] + c[2] <= 400.01 && c[1] + c[3] <= 200.01);
        }
        for i in 0..cells.len() {
            for j in i + 1..cells.len() {
                let (a, b) = (cells[i], cells[j]);
                let w = (a[0] + a[2]).min(b[0] + b[2]) - a[0].max(b[0]);
                let h = (a[1] + a[3]).min(b[1] + b[3]) - a[1].max(b[1]);
                assert!(w <= 0.01 || h <= 0.01, "{i} and {j} overlap");
            }
        }
    }

    #[test]
    fn treemap_of_nothing_or_one_group() {
        assert!(layout(&[], [0.0, 0.0, 10.0, 10.0]).is_empty());
        assert_eq!(
            layout(&[5], [1.0, 2.0, 10.0, 10.0]),
            vec![[1.0, 2.0, 10.0, 10.0]]
        );
        assert_eq!(layout(&[0, 0], [0.0, 0.0, 10.0, 10.0])[1][2], 0.0);
    }
}
