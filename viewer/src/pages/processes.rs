//! The Processes page.

use crate::app::*;

impl App {
    pub(in crate::app) fn processes_view(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see its processes.");
            return;
        }
        if self.processes.is_empty() {
            ui.label("This run has no process list (processes.csv). Run the RAM map step with a symbol file to recover it.");
            return;
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Processes: {}", self.processes.len()))
                    .strong()
                    .size(15.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.proc_filter)
                    .hint_text("filter by name or PID")
                    .desired_width(200.0),
            );
            ui.checkbox(&mut self.proc_tree, "Parent and child tree");
            let threads: i64 = self.processes.iter().filter_map(|p| p.threads).sum();
            ui.label(RichText::new(format!("{threads} threads in total")).color(MUTED));
        });
        ui.separator();

        // Depth in the parent chain, for the tree view.
        let by_pid: BTreeMap<i64, &Process> = self
            .processes
            .iter()
            .filter_map(|p| p.pid.map(|x| (x, p)))
            .collect();
        let mut ordered: Vec<(usize, &Process)> = Vec::new();
        if self.proc_tree {
            let mut children: BTreeMap<i64, Vec<&Process>> = BTreeMap::new();
            let mut roots = Vec::new();
            for p in &self.processes {
                match p.ppid {
                    Some(pp) if by_pid.contains_key(&pp) && Some(pp) != p.pid => {
                        children.entry(pp).or_default().push(p)
                    }
                    _ => roots.push(p),
                }
            }
            let mut seen = BTreeSet::new();
            let mut stack: Vec<(usize, &Process)> =
                roots.into_iter().rev().map(|p| (0, p)).collect();
            while let Some((d, p)) = stack.pop() {
                if let Some(pid) = p.pid {
                    if !seen.insert(pid) {
                        continue;
                    }
                    if let Some(kids) = children.get(&pid) {
                        for k in kids.iter().rev() {
                            stack.push((d + 1, k));
                        }
                    }
                }
                ordered.push((d, p));
            }
        } else {
            ordered = self.processes.iter().map(|p| (0, p)).collect();
        }
        let needle = self.proc_filter.to_lowercase();
        let ordered: Vec<(usize, Process)> = ordered
            .into_iter()
            .filter(|(_, p)| {
                needle.is_empty()
                    || p.name.to_lowercase().contains(&needle)
                    || p.pid.map(|x| x.to_string()) == Some(needle.clone())
            })
            .map(|(d, p)| (d, p.clone()))
            .collect();

        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        let avail = ui.available_height();
        let mut clicked = None;
        // The table takes the top part and the per-process page the rest, each in its own space, so
        // the table's column lines never run under the page.
        let table_h = if self.proc_selected.is_some() {
            (avail * 0.4).max(text_h * 4.0)
        } else {
            (avail - text_h * 2.0).max(text_h * 4.0)
        };
        let scroll_to = if self.proc_scroll {
            self.proc_scroll = false;
            ordered
                .iter()
                .position(|(_, p)| p.pid.is_some() && p.pid == self.proc_selected)
        } else {
            None
        };
        // Selectable labels take a click for text selection, so a click on a cell's text did not
        // select the row; with them off, a click anywhere on a row reaches the row's own handler.
        let width = ui.available_width();
        ui.allocate_ui(Vec2::new(width, table_h), |ui| {
            ui.set_max_height(table_h);
            ui.style_mut().interaction.selectable_labels = false;
            let mut table = TableBuilder::new(ui);
            if let Some(index) = scroll_to {
                table = table.scroll_to_row(index, Some(egui::Align::Center));
            }
            table
                .id_salt("procs")
                .max_scroll_height(table_h - text_h)
                .auto_shrink([false, false])
                .striped(true)
                .resizable(true)
                .sense(Sense::click())
                .column(TCol::initial(70.0))
                .column(TCol::initial(70.0))
                .column(TCol::initial(320.0).clip(true))
                .column(TCol::initial(70.0))
                .column(TCol::initial(70.0))
                .column(TCol::initial(80.0))
                .column(TCol::initial(90.0))
                .column(TCol::remainder())
                .header(text_h, |mut h| {
                    for t in [
                        "PID", "Parent", "Name", "UID", "Threads", "State", "Kernel", "Found",
                    ] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|body| {
                    body.rows(text_h, ordered.len(), |mut row| {
                        let (depth, p) = &ordered[row.index()];
                        row.set_selected(p.pid.is_some() && p.pid == self.proc_selected);
                        let n = p
                            .pid
                            .and_then(|x| self.finding_count_by_pid.get(&x))
                            .copied()
                            .unwrap_or(0);
                        let opt = |v: Option<i64>| v.map(|x| x.to_string()).unwrap_or_default();
                        row.col(|ui| {
                            ui.monospace(opt(p.pid));
                        });
                        row.col(|ui| {
                            ui.monospace(opt(p.ppid));
                        });
                        row.col(|ui| {
                            let role = ufviewer_role(&p.name);
                            let mut t =
                                RichText::new(format!("{}{}", "   ".repeat(*depth), p.name));
                            if role == "keyboard" {
                                t = t.color(rgb(Category::Typing.colour())).strong();
                            }
                            ui.add(egui::Label::new(t).truncate());
                        });
                        row.col(|ui| {
                            ui.label(opt(p.uid));
                        });
                        row.col(|ui| {
                            ui.label(opt(p.threads));
                        });
                        row.col(|ui| {
                            ui.label(&p.state);
                        });
                        row.col(|ui| {
                            ui.label(&p.kernel_thread);
                        });
                        row.col(|ui| {
                            if n > 0 {
                                ui.label(RichText::new(n.to_string()).color(ACCENT).strong());
                            }
                        });
                        if row.response().clicked() {
                            clicked = p.pid;
                        }
                    });
                });
        });
        if clicked.is_some() {
            self.proc_selected = clicked;
        }
        ui.separator();
        self.process_detail(ui);
    }

    /// Select a process from the per-process page (a parent in the chain): clear a filter that would
    /// hide it and scroll the table to it.
    fn jump_to_process(&mut self, pid: i64) {
        self.proc_selected = Some(pid);
        if !self.proc_filter.is_empty() {
            self.proc_filter.clear();
        }
        self.proc_scroll = true;
    }

    fn process_detail(&mut self, ui: &mut egui::Ui) {
        let Some(pid) = self.proc_selected else {
            ui.label(
                RichText::new(
                    "Select a process to see its details, parents, open files and memory mappings.",
                )
                .color(MUTED),
            );
            return;
        };
        let name = self
            .processes
            .iter()
            .find(|p| p.pid == Some(pid))
            .map(|p| p.name.clone())
            .unwrap_or_default();
        let regions: Vec<Region> = self
            .regions
            .iter()
            .filter(|r| r.pid == Some(pid))
            .cloned()
            .collect();
        let n = self.finding_count_by_pid.get(&pid).copied().unwrap_or(0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("PID {pid}  {name}")).strong());
            ui.label(
                RichText::new(format!("{} mappings, {n} findings", regions.len())).color(MUTED),
            );
            if n > 0 && ui.button("Show its findings").clicked() {
                self.filter = Filter {
                    pid: Some(pid),
                    ..Filter::default()
                };
                self.dirty = true;
                self.view = View::Findings;
            }
            if ui.button("Search its pages").clicked() {
                self.search_scope = Scope::Process(pid);
                self.view = View::Search;
            }
        });
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.proc_tab, 0, "Details");
            ui.selectable_value(
                &mut self.proc_tab,
                1,
                format!("Memory mappings ({})", regions.len()),
            );
        });
        ui.separator();
        if self.proc_tab == 0 {
            self.process_page(ui, pid);
            return;
        }
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 4.0;
        TableBuilder::new(ui)
            .id_salt("regions")
            .striped(true)
            .resizable(true)
            .column(TCol::initial(150.0))
            .column(TCol::initial(150.0))
            .column(TCol::initial(90.0))
            .column(TCol::initial(60.0))
            .column(TCol::remainder().clip(true))
            .header(text_h, |mut h| {
                for t in ["Start", "End", "Size", "Perms", "Name"] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(text_h, regions.len(), |mut row| {
                    let r = &regions[row.index()];
                    row.col(|ui| {
                        ui.monospace(hex_opt(r.start));
                    });
                    row.col(|ui| {
                        ui.monospace(hex_opt(r.end));
                    });
                    row.col(|ui| {
                        let size = match (r.start, r.end) {
                            (Some(s), Some(e)) if e > s => size_text(e - s),
                            _ => String::new(),
                        };
                        ui.label(size);
                    });
                    row.col(|ui| {
                        ui.monospace(&r.permissions);
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(or_dash(&r.name)).truncate());
                    });
                });
            });
        if regions.is_empty() {
            ui.label(
                RichText::new("No mappings recorded for this process (regions.csv).").color(MUTED),
            );
        }
    }

    /// The per-process page: who the process is, where it came from, what it had open and what the
    /// checks said about it. Every line has text; unknown values say so.
    fn process_page(&mut self, ui: &mut egui::Ui, pid: i64) {
        let Some(p) = self.processes.iter().find(|p| p.pid == Some(pid)).cloned() else {
            ui.label(
                RichText::new(format!(
                    "PID {pid} is not in this bundle's process list (processes.csv)."
                ))
                .color(WARN),
            );
            return;
        };
        let chain = procview::chain_of(&p, &self.processes);
        let files = procview::open_files_of(pid, &self.open_files);
        let has_list = !self.open_files.is_empty();
        let indicators = procview::indicators_of(pid, &self.process_indicators);
        let hidden = procview::hidden_of(pid, &self.hidden_rows);
        let indicator_meta = self
            .bundle
            .as_ref()
            .map(|b| b.meta.clone())
            .unwrap_or_default();
        let list_state = procview::indicator_state(&indicator_meta);
        let list_hits = procview::indicator_matches_of(pid, &self.indicator_matches);
        let names: BTreeMap<i64, String> = self
            .processes
            .iter()
            .filter_map(|q| q.pid.map(|x| (x, q.name.clone())))
            .collect();
        self.reverse_start(ui, pid);
        let mut jump = None;
        egui::ScrollArea::vertical()
            .id_salt("proc_page")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Grid::new("proc_page_grid")
                    .num_columns(2)
                    .spacing([16.0, 4.0])
                    .striped(true)
                    .show(ui, |ui| {
                        for (label, value) in procview::detail_lines(&p) {
                            ui.label(RichText::new(label).color(MUTED));
                            let colour = if value.starts_with("unknown") || value.starts_with("not read")
                            {
                                WARN
                            } else {
                                ui.visuals().text_color()
                            };
                            ui.add(egui::Label::new(RichText::new(value).color(colour)).wrap());
                            ui.end_row();
                        }
                        ui.label(RichText::new("Parent chain").color(MUTED));
                        ui.horizontal_wrapped(|ui| {
                            let links = procview::chain_links(&chain);
                            for (i, link) in links.iter().enumerate() {
                                if i > 0 {
                                    ui.label(RichText::new(">").color(MUTED));
                                }
                                match link.pid {
                                    Some(parent) if names.contains_key(&parent) => {
                                        let label = format!("{parent} {}", names[&parent]);
                                        if ui
                                            .link(label)
                                            .on_hover_text("Show this parent")
                                            .clicked()
                                        {
                                            jump = Some(parent);
                                        }
                                    }
                                    Some(parent) => {
                                        ui.label(format!("{parent}"));
                                    }
                                    None => {
                                        ui.label(RichText::new(&link.text).color(WARN));
                                    }
                                }
                            }
                            if links.is_empty() {
                                ui.label(RichText::new("unknown (not recorded)").color(WARN));
                            }
                        });
                        ui.end_row();
                        ui.label(RichText::new("Open files").color(MUTED));
                        ui.label(procview::open_files_text(&p, files.len(), has_list));
                        ui.end_row();
                    });
                ui.add_space(6.0);
                ui.label(RichText::new("Indicators for this process").strong());
                if indicators.is_empty() && hidden.is_empty() {
                    ui.label(
                        RichText::new(
                            "None recorded: no process indicator rule matched it, and the hidden \
                             process check did not list it (see Threat checks for whether the checks ran).",
                        )
                        .color(MUTED),
                    );
                }
                for i in &indicators {
                    ui.label(
                        RichText::new(format!(
                            "{} ({}, {}): {}",
                            i.rule, i.kind, i.strength, i.what
                        ))
                        .color(if i.kind == "indicator" { WARN } else { MUTED }),
                    );
                }
                for h in &hidden {
                    ui.label(
                        RichText::new(format!(
                            "Hidden process check: {}",
                            procview::hidden_line(h)
                        ))
                        .color(if h.indicator == "yes" { WARN } else { MUTED }),
                    );
                }
                ui.add_space(6.0);
                ui.label(RichText::new("Indicator file matches for this process").strong());
                ui.label(
                    RichText::new(
                        "From a published indicator list, not from the kernel's records; kept apart \
                         from the rule matches above.",
                    )
                    .color(MUTED),
                );
                if let Some(line) = procview::indicator_status_line(list_state, list_hits.len()) {
                    ui.add(egui::Label::new(RichText::new(line).color(MUTED)).wrap());
                }
                if !list_hits.is_empty() {
                    for wording in procview::indicator_hit_wording(&list_hits) {
                        ui.add(egui::Label::new(RichText::new(wording).color(WARN)).wrap());
                    }
                    for m in &list_hits {
                        ui.add(
                            egui::Label::new(
                                RichText::new(procview::indicator_match_line(m)).color(WARN),
                            )
                            .wrap(),
                        );
                    }
                }
                let limits = procview::indicator_limits(&indicator_meta);
                if !limits.is_empty() {
                    ui.label(RichText::new("Limits of this check").color(MUTED));
                    for text in limits
                        .iter()
                        .chain(procview::indicator_kinds_not_checked(&indicator_meta).iter())
                    {
                        ui.add(
                            egui::Label::new(RichText::new(format!("- {text}")).color(MUTED)).wrap(),
                        );
                    }
                }
                if has_list && files.is_empty() {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("No open files are listed for this process in open-files.csv.")
                            .color(MUTED),
                    );
                } else if has_list {
                    ui.add_space(6.0);
                    ui.label(RichText::new(format!("Open files ({})", files.len())).strong());
                    egui::Grid::new("proc_open_files")
                        .num_columns(3)
                        .spacing([16.0, 2.0])
                        .striped(true)
                        .show(ui, |ui| {
                            ui.strong("FD");
                            ui.strong("Kind");
                            ui.strong("Name");
                            ui.end_row();
                            for f in files.iter().take(2000) {
                                ui.monospace(procview::known_or(f.fd, "?"));
                                ui.label(or_dash(&f.kind));
                                ui.label(or_dash(&f.name));
                                ui.end_row();
                            }
                        });
                    if files.len() > 2000 {
                        ui.label(
                            RichText::new(format!(
                                "The first 2000 of {} are shown; all are in open-files.csv.",
                                files.len()
                            ))
                            .color(MUTED),
                        );
                    }
                }
            });
        if let Some(parent) = jump {
            self.jump_to_process(parent);
        }
    }

    /// "Start reverse engineering" on a process (design section 3, item 1): the plan is shown
    /// first, and only on Start do the export and the triage run, as one job in the Jobs panel.
    fn reverse_start(&mut self, ui: &mut egui::Ui, pid: i64) {
        let bundle = PathBuf::from(self.bundle_path.trim());
        let image = PathBuf::from(self.image_path.trim());
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let folder = ufviewer::launch::reverse_folder(&bundle, pid, stamp);
        let cli = ufviewer::launch::find_cli_here();
        let blocker = ufviewer::launch::reverse_blocker(&image, &folder, cli.is_some());
        ui.horizontal(|ui| {
            let button = ui.add_enabled(
                blocker.is_none() && self.reverse_confirm != Some(pid),
                egui::Button::new("Start reverse engineering..."),
            );
            if button.clicked() {
                self.reverse_confirm = Some(pid);
            }
            if let Some(why) = &blocker {
                ui.label(RichText::new(why).color(WARN));
            }
        });
        if self.reverse_confirm != Some(pid) {
            return;
        }
        let steps = ufviewer::launch::reverse_process_steps(&image, pid, &folder);
        let mut start = false;
        egui::Frame::new()
            .stroke(Stroke::new(1.0, WARN))
            .corner_radius(6.0)
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.label(format!(
                    "This reads PID {pid}'s present pages from the image (read-only), writes them to a new folder, then writes the triage of that export beside it: code objects, sensitive API references and strings. Every line is an indicator to investigate. Ghidra and JADX are not started."
                ));
                ui.label(RichText::new(format!("New folder: {}", folder.display())).monospace());
                for args in &steps {
                    ui.label(RichText::new(format!("{} {}", ufviewer::launch::CLI_NAME, args.join(" "))).monospace().size(12.0));
                }
                ui.horizontal(|ui| {
                    if ui.add_enabled(blocker.is_none(), egui::Button::new("Start")).clicked() {
                        start = true;
                    }
                    if ui.button("Cancel").clicked() {
                        self.reverse_confirm = None;
                    }
                });
            });
        if let (true, Some(program)) = (start, &cli) {
            self.reverse_confirm = None;
            self.jobs.push(Job {
                title: format!("Reverse engineering PID {pid}"),
                folder: folder.clone(),
                started: std::time::Instant::now(),
                log: ufviewer::launch::start_steps(program, steps),
            });
            self.message = format!("Started: see Jobs. Writing {}", folder.display());
        }
    }
}

/// The app role the Python tool would give a process name, for highlighting keyboards.
fn ufviewer_role(name: &str) -> &'static str {
    let n = name.to_lowercase();
    if n.contains("inputmethod")
        || n.contains("keyboard")
        || n.contains("honeyboard")
        || n.contains("swiftkey")
    {
        "keyboard"
    } else {
        ""
    }
}
