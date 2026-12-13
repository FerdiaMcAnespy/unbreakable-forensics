//! The Search page.

use crate::app::*;

impl App {
    fn scope_spans(&self, img: &Image) -> Vec<(u64, u64)> {
        match &self.search_scope {
            Scope::Whole => img.data_spans(),
            Scope::Range(i) => img
                .ranges
                .get(*i)
                .map(|r| vec![(r.data_offset, r.data_offset + r.len())])
                .unwrap_or_default(),
            Scope::Label(l) => self
                .runs
                .iter()
                .filter(|r| &r.memory_label == l)
                .flat_map(|r| img.spans_for_physical(r.first, r.end))
                .collect(),
            Scope::Process(pid) => {
                let prefix = format!("{pid} ");
                self.runs
                    .iter()
                    .filter(|r| {
                        r.class == "anon"
                            && r.detail.starts_with(&prefix)
                            && !r.detail.contains(" more")
                    })
                    .flat_map(|r| img.spans_for_physical(r.first, r.end))
                    .collect()
            }
        }
    }

    pub(in crate::app) fn start_search(&mut self) {
        let Some(img) = self.image.clone() else {
            self.message = "Open the image to search it.".into();
            return;
        };
        let re = match search::compile(
            self.search_mode,
            &self.search_query,
            self.search_ignore_case,
        ) {
            Ok(r) => r,
            Err(e) => {
                self.message = format!("Search not started: {e}");
                return;
            }
        };
        let spans = self.scope_spans(&img);
        if spans.is_empty() {
            self.message = format!(
                "Nothing to search: {} holds no bytes in this image.",
                self.search_scope.describe()
            );
            return;
        }
        let progress = Arc::new(Progress::default());
        let result = Arc::new(Mutex::new(None));
        let (p2, r2, limit) = (progress.clone(), result.clone(), self.search_limit);
        std::thread::spawn(move || {
            let out = search::run(img.bytes(), &re, &spans, limit, &p2);
            if let Ok(mut slot) = r2.lock() {
                *slot = Some(Ok(out));
            }
        });
        self.search_job = Some(SearchJob {
            progress,
            result,
            query: self.search_query.clone(),
            mode: self.search_mode,
            scope: self.search_scope.clone(),
        });
        self.search_done = None;
        self.message = "Searching in the background.".into();
    }

    pub(in crate::app) fn poll_search(&mut self) {
        let Some(job) = &self.search_job else { return };
        let finished = job.result.lock().ok().and_then(|mut s| s.take());
        if let Some(res) = finished {
            let cancelled = job.progress.cancel.load(Ordering::Relaxed);
            match res {
                Ok((hits, limited)) => {
                    self.message = format!(
                        "{} {}{}{}.",
                        hits.len(),
                        if hits.len() == 1 { "match" } else { "matches" },
                        if limited {
                            " (stopped at the limit)"
                        } else {
                            ""
                        },
                        if cancelled {
                            " before you stopped it"
                        } else {
                            ""
                        }
                    );
                    self.search_done = Some(SearchDone {
                        hits,
                        limited,
                        query: job.query.clone(),
                        mode: job.mode,
                        ignore_case: self.search_ignore_case,
                        scope: job.scope.clone(),
                        cancelled,
                    });
                }
                Err(e) => self.message = format!("Search failed: {e}"),
            }
            self.search_job = None;
        }
    }

    pub(in crate::app) fn search_view(&mut self, ui: &mut egui::Ui) {
        self.poll_search();
        ui.label(RichText::new("Search the image").strong().size(15.0));
        ui.label(RichText::new("Your own search over the raw bytes, as in Volatility's yarascan or a hex editor. Each match is tied to its physical address and the RAM map's page owner.").color(MUTED));
        if self.image.is_none() {
            ui.label(RichText::new("Open the image to search it.").color(WARN));
            return;
        }
        ui.add_space(4.0);
        egui::Grid::new("searchform")
            .num_columns(2)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("Search for");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.search_query)
                        .desired_width(420.0)
                        .font(egui::TextStyle::Monospace)
                        .hint_text(match self.search_mode {
                            Mode::Ascii => "password",
                            Mode::Utf16Le => {
                                "text held as UTF-16LE, as Java and Android apps keep it"
                            }
                            Mode::Hex => "FF D8 FF ?? 00 10 4A 46",
                            Mode::Regex => "typedWord=[a-z]{3,}",
                        }),
                );
                if r.lost_focus()
                    && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    && self.search_job.is_none()
                {
                    self.start_search();
                }
                ui.end_row();
                ui.label("Quick fill");
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("search_sig_preset")
                        .selected_text("File header...")
                        .width(140.0)
                        .show_ui(ui, |ui| {
                            for sig in signatures::BUILT_IN {
                                if ui.selectable_label(false, sig.name).clicked() {
                                    self.search_mode = Mode::Hex;
                                    self.search_query = sig.header_hex();
                                }
                            }
                        });
                    if ui
                        .button("Printable strings (8+)")
                        .on_hover_text(
                            "Fill a regex that finds runs of 8 or more printable ASCII characters",
                        )
                        .clicked()
                    {
                        self.search_mode = Mode::Regex;
                        self.search_query = "[\\x20-\\x7e]{8,}".into();
                    }
                });
                ui.end_row();
                ui.label("As");
                ui.horizontal(|ui| {
                    for m in MODES {
                        ui.radio_value(&mut self.search_mode, *m, m.name());
                    }
                });
                ui.end_row();
                ui.label("Options");
                ui.horizontal(|ui| {
                    ui.add_enabled(
                        self.search_mode != Mode::Hex,
                        egui::Checkbox::new(
                            &mut self.search_ignore_case,
                            "ignore case (ASCII letters)",
                        ),
                    );
                    ui.label("stop after");
                    ui.add(egui::DragValue::new(&mut self.search_limit).range(1..=10_000_000));
                    ui.label("matches");
                });
                ui.end_row();
                ui.label("In");
                ui.horizontal(|ui| {
                    let labels: BTreeSet<String> =
                        self.runs.iter().map(|r| r.memory_label.clone()).collect();
                    let ranges = self.image.as_ref().map(|i| i.ranges.len()).unwrap_or(0);
                    egui::ComboBox::from_id_salt("scope")
                        .selected_text(self.search_scope.describe())
                        .width(260.0)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.search_scope,
                                Scope::Whole,
                                "whole image",
                            );
                            for l in labels {
                                let s = Scope::Label(l.clone());
                                let text = s.describe();
                                ui.selectable_value(&mut self.search_scope, s, text);
                            }
                            for i in 0..ranges {
                                ui.selectable_value(
                                    &mut self.search_scope,
                                    Scope::Range(i),
                                    format!("LiME range {i}"),
                                );
                            }
                            if let Scope::Process(p) = self.search_scope {
                                ui.selectable_value(
                                    &mut self.search_scope,
                                    Scope::Process(p),
                                    format!("anonymous pages of PID {p}"),
                                );
                            }
                        });
                    ui.label(
                        RichText::new("(pick a process in Processes to search only its pages)")
                            .small()
                            .color(MUTED),
                    );
                });
                ui.end_row();
            });
        ui.horizontal(|ui| {
            if self.search_job.is_none() {
                if ui
                    .add(
                        egui::Button::new(RichText::new("Search").strong())
                            .fill(ACCENT.gamma_multiply(0.6)),
                    )
                    .clicked()
                {
                    self.start_search();
                }
            } else if ui.button("Stop").clicked() {
                if let Some(j) = &self.search_job {
                    j.progress.cancel.store(true, Ordering::Relaxed);
                }
            }
            if let Ok(p) = search::pattern(
                self.search_mode,
                &self.search_query,
                self.search_ignore_case,
            ) {
                ui.label(
                    RichText::new(format!("byte pattern: {p}"))
                        .monospace()
                        .small()
                        .color(MUTED),
                );
            }
        });
        if let Some(job) = &self.search_job {
            let (d, t) = (
                job.progress.done.load(Ordering::Relaxed),
                job.progress.total.load(Ordering::Relaxed).max(1),
            );
            ui.add(egui::ProgressBar::new(d as f32 / t as f32).text(format!(
                "{} of {}",
                size_text(d),
                size_text(t)
            )));
            ui.ctx().request_repaint();
        }
        ui.separator();
        let Some(done) = self.search_done.clone() else {
            return;
        };
        let img = self.image.clone().unwrap();
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "{} {}",
                    done.hits.len(),
                    if done.hits.len() == 1 {
                        "match"
                    } else {
                        "matches"
                    }
                ))
                .strong(),
            );
            if done.limited {
                ui.label(RichText::new("stopped at the limit: there may be more").color(WARN));
            }
            if done.cancelled {
                ui.label(RichText::new("stopped by you: the search is incomplete").color(WARN));
            }
            if ui.button("Export CSV").clicked() {
                let text = self.export_hits(&done, &img);
                self.export("search-export", text);
            }
        });
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        let selected = match self.selection {
            Selection::Hit(i) => Some(i),
            _ => None,
        };
        let mut clicked = None;
        let bundle = self.bundle.as_ref();
        TableBuilder::new(ui)
            .id_salt("hits")
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .column(TCol::initial(60.0))
            .column(TCol::initial(120.0))
            .column(TCol::initial(120.0))
            .column(TCol::initial(110.0))
            .column(TCol::initial(220.0).clip(true))
            .column(TCol::initial(220.0).clip(true))
            .column(TCol::remainder().clip(true))
            .header(text_h, |mut h| {
                for t in [
                    "#",
                    "File offset",
                    "Physical",
                    "Memory",
                    "Page owner",
                    "Match",
                    "Context",
                ] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(text_h, done.hits.len(), |mut row| {
                    let i = row.index();
                    let hit = done.hits[i];
                    let phys = img.physical_of(hit.offset);
                    let run = phys.and_then(|p| bundle.and_then(|b| b.page_run_at(p)));
                    row.set_selected(selected == Some(i));
                    row.col(|ui| {
                        ui.label((i + 1).to_string());
                    });
                    row.col(|ui| {
                        ui.monospace(format!("{:#x}", hit.offset));
                    });
                    row.col(|ui| {
                        ui.monospace(hex_opt(phys));
                    });
                    row.col(|ui| match &run {
                        Some(r) => {
                            ui.label(
                                RichText::new(&r.memory_label).color(label_colour(&r.memory_label)),
                            );
                        }
                        None => {
                            ui.label(RichText::new("not mapped").color(MUTED));
                        }
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(
                                run.as_ref()
                                    .map(|r| format!("{} {}", r.class, r.detail))
                                    .unwrap_or_default(),
                            )
                            .truncate(),
                        );
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(search::decoded(img.bytes(), hit, done.mode))
                                    .monospace(),
                            )
                            .truncate(),
                        );
                    });
                    row.col(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(search::preview(
                                    img.bytes(),
                                    hit.offset,
                                    hit.len,
                                    16,
                                ))
                                .monospace()
                                .small(),
                            )
                            .truncate(),
                        );
                    });
                    if row.response().clicked() {
                        clicked = Some(i);
                    }
                });
            });
        if let Some(i) = clicked {
            self.selection = Selection::Hit(i);
        }
    }

    fn export_hits(&self, done: &SearchDone, img: &Image) -> String {
        let filter = format!(
            "query {:?} as {}{}; scope {}; limit {}{}{}",
            done.query,
            done.mode.name(),
            if done.ignore_case && done.mode != Mode::Hex {
                ", ignore case"
            } else {
                ""
            },
            done.scope.describe(),
            self.search_limit,
            if done.limited {
                "; stopped at the limit"
            } else {
                ""
            },
            if done.cancelled {
                "; stopped by the user, incomplete"
            } else {
                ""
            },
        );
        let mut out = model::export_header(&self.export_header("search", filter));
        out.push_str(
            "Number,File offset,Length,Physical address,Memory,Page class,Page owner,Match\n",
        );
        for (i, hit) in done.hits.iter().enumerate() {
            let phys = img.physical_of(hit.offset);
            let run = phys.and_then(|p| self.bundle.as_ref().and_then(|b| b.page_run_at(p)));
            let (label, class, detail) = run
                .map(|r| (r.memory_label, r.class, r.detail))
                .unwrap_or(("not mapped".into(), String::new(), String::new()));
            out.push_str(&format!(
                "{},{:#x},{},{},{},{},{},{}\n",
                i + 1,
                hit.offset,
                hit.len,
                phys.map(|p| format!("{p:#x}")).unwrap_or_default(),
                model::csv_field(&label),
                model::csv_field(&class),
                model::csv_field(&detail),
                model::csv_field(&search::decoded(img.bytes(), *hit, done.mode)),
            ));
        }
        out
    }
}
