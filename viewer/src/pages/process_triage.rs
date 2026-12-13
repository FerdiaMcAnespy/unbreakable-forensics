//! The Process triage page.

use crate::app::*;

impl App {
    /// Hand one code object to Ghidra or JADX (design section 2.5): the plan is shown
    /// first; Start runs `reverse-handover`, which copies the object, starts the tool on the copy
    /// and records the run, as one job in the Jobs panel. The viewer starts only its own program.
    fn handover_section(&mut self, ui: &mut egui::Ui, folder: &TriageFolder) {
        let Some(objects) = folder.tables.first() else {
            return;
        };
        let choices: Vec<(String, String, &'static str)> = objects
            .rows
            .iter()
            .filter_map(|row| {
                let (address, kind, state) = (row.first()?, row.get(1)?, row.get(2)?);
                let tool = ufviewer::launch::handover_tool(address, kind, state)?;
                Some((address.clone(), kind.clone(), tool))
            })
            .collect();
        if choices.is_empty() {
            return;
        }
        let triage = PathBuf::from(self.triage_path.trim());
        let export = triage
            .parent()
            .unwrap_or(Path::new("."))
            .join(&folder.export);
        let cli = ufviewer::launch::find_cli_here();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        ui.collapsing(format!("Hand over to Ghidra or JADX ({})", choices.len()), |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "A whole DEX goes to JADX and an ELF to Ghidra. The object's bytes are copied                          into a new job folder and the tool is started on the copy, with no network                          option, a time limit and its output hashed. The tool cannot stop another                          program from connecting; the firewall rule for the Java they use does. Ghidra                          writes this PC's user name into its log and project, so the job folder stays                          on this PC.",
                    )
                    .color(MUTED),
                )
                .wrap(),
            );
            for (address, kind, tool) in &choices {
                let job = ufviewer::launch::handover_folder(&triage, tool, address, stamp);
                let blocker = ufviewer::launch::handover_blocker(&export, &job, cli.is_some());
                let name = if *tool == "jadx" { "JADX" } else { "Ghidra" };
                let open = self.handover_confirm.as_ref() == Some(&(address.clone(), *tool));
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("{kind} at {address}")).monospace());
                    if ui
                        .add_enabled(
                            blocker.is_none() && !open,
                            egui::Button::new(format!("Hand over to {name}...")),
                        )
                        .clicked()
                    {
                        self.handover_confirm = Some((address.clone(), *tool));
                    }
                    if let Some(why) = &blocker {
                        ui.label(RichText::new(why).color(WARN));
                    }
                });
                if !open {
                    continue;
                }
                let steps = ufviewer::launch::handover_steps(&triage, &export, address, tool, &job);
                let mut start = false;
                egui::Frame::new()
                    .stroke(Stroke::new(1.0, WARN))
                    .corner_radius(6.0)
                    .inner_margin(10.0)
                    .show(ui, |ui| {
                        ui.label(format!(
                            "This starts {name} on a copy of the {kind} at {address}, in a new folder. It runs until it finishes or reaches its time limit; Cancel in Jobs stops it."
                        ));
                        ui.label(RichText::new(format!("New folder: {}", job.display())).monospace());
                        for args in &steps {
                            ui.label(
                                RichText::new(format!("{} {}", ufviewer::launch::CLI_NAME, args.join(" ")))
                                    .monospace()
                                    .size(12.0),
                            );
                        }
                        ui.horizontal(|ui| {
                            if ui.add_enabled(blocker.is_none(), egui::Button::new("Start")).clicked() {
                                start = true;
                            }
                            if ui.button("Cancel").clicked() {
                                self.handover_confirm = None;
                            }
                        });
                    });
                if let (true, Some(program)) = (start, &cli) {
                    self.handover_confirm = None;
                    self.jobs.push(Job {
                        title: format!("{name} on the {kind} at {address}"),
                        folder: job.clone(),
                        started: std::time::Instant::now(),
                        log: ufviewer::launch::start_steps(program, steps),
                    });
                    self.message = format!("Started: see Jobs. Writing {}", job.display());
                }
            }
        });
    }

    /// The handover jobs beside the triage folder for each code object that has any.
    fn triage_jobs_of(
        path: &Path,
        folder: &TriageFolder,
    ) -> Vec<(String, Vec<triageview::JobEntry>)> {
        let Some(objects) = folder.tables.first() else {
            return Vec::new();
        };
        objects
            .rows
            .iter()
            .filter_map(|row| row.first())
            .map(|address| (address.clone(), triageview::jobs_for(path, address)))
            .filter(|(_, jobs)| !jobs.is_empty())
            .collect()
    }

    /// Each code object's handover jobs: the job record and Ghidra's results beside the object.
    /// Names are Ghidra's labels for the bytes; the panel adds no judgement.
    fn handover_results_section(&mut self, ui: &mut egui::Ui) {
        if ui.button("Reload handover results").clicked() {
            if let Some(folder) = self.triage.clone() {
                self.triage_jobs =
                    Self::triage_jobs_of(&PathBuf::from(self.triage_path.trim()), &folder);
            }
        }
        if self.triage_jobs.is_empty() {
            ui.label(
                RichText::new("No handover job folders beside this triage folder.").color(MUTED),
            );
            return;
        }
        for (address, jobs) in &self.triage_jobs {
            ui.collapsing(format!("Object {address}: {} jobs", jobs.len()), |ui| {
                for (name, job) in jobs {
                    let job = match job {
                        Ok(job) => job,
                        Err(why) => {
                            ui.label(
                                RichText::new(format!("{name}: not shown: {why}")).color(WARN),
                            );
                            continue;
                        }
                    };
                    ui.label(RichText::new(name).strong().monospace());
                    egui::Grid::new(("job_record", name))
                        .striped(true)
                        .num_columns(2)
                        .show(ui, |ui| {
                            for (k, v) in &job.record {
                                ui.label(RichText::new(k).color(MUTED));
                                ui.add(egui::Label::new(v).wrap());
                                ui.end_row();
                            }
                        });
                    for table in &job.results {
                        ui.collapsing(format!("{} ({})", table.title, table.rows.len()), |ui| {
                            egui::ScrollArea::both()
                                .id_salt(("job_results", name, &table.title))
                                .max_height(240.0)
                                .show(ui, |ui| {
                                    egui::Grid::new(("job_table", name, &table.title))
                                        .striped(true)
                                        .num_columns(table.columns.len())
                                        .show(ui, |ui| {
                                            for c in &table.columns {
                                                ui.strong(c);
                                            }
                                            ui.end_row();
                                            for row in &table.rows {
                                                for cell in row {
                                                    ui.label(RichText::new(cell).monospace());
                                                }
                                                ui.end_row();
                                            }
                                        });
                                });
                        });
                    }
                    for note in &job.notes {
                        ui.add(egui::Label::new(RichText::new(note).color(MUTED)).wrap());
                    }
                }
            });
        }
    }

    pub(in crate::app) fn open_triage_folder(&mut self) {
        let path = PathBuf::from(self.triage_path.trim());
        match triageview::load(&path) {
            Ok(folder) => {
                self.message = format!(
                    "Opened the triage of {} from {}; every file matched its SHA256SUMS.",
                    folder.process,
                    path.display()
                );
                self.triage_jobs = Self::triage_jobs_of(&path, &folder);
                self.triage = Some(folder);
                self.triage_table = 0;
                self.triage_filter.clear();
                self.triage_shown.0 = usize::MAX;
            }
            Err(error) => {
                self.message = format!("The triage folder was not opened: {error}");
            }
        }
    }

    /// The Process triage page (design section 3, item 3): a reverse-process folder, one table at
    /// a time with a filter. Every row is an indicator to investigate.
    pub(in crate::app) fn process_triage_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new("Process triage").strong().size(15.0));
        ui.add(
            egui::Label::new(
                RichText::new(
                    "A folder written by reverse-process (Start reverse engineering on a process \
                     page, or the command line): the code objects found in one process export, \
                     references to a named list of sensitive APIs, indicator file matches, \
                     references, strings and what was not analysed. Every file is checked against \
                     SHA256SUMS before it is shown. Every row is an indicator to investigate, not a \
                     verdict; a reference is not a call.",
                )
                .color(MUTED),
            )
            .wrap(),
        );
        ui.horizontal(|ui| {
            ui.label("Folder");
            ui.add(
                egui::TextEdit::singleline(&mut self.triage_path)
                    .desired_width(360.0)
                    .hint_text("a reverse-process output folder"),
            );
            #[cfg(windows)]
            if ui.button("Browse  ").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    self.triage_path = p.display().to_string();
                }
            }
            if ui.button("Open").clicked() {
                self.open_triage_folder();
            }
        });
        let Some(folder) = self.triage.clone() else {
            ui.label("Open a reverse-process folder to see its triage.");
            return;
        };
        ui.separator();
        egui::Grid::new("triage_folder")
            .striped(true)
            .num_columns(2)
            .show(ui, |ui| {
                for (k, v) in [
                    ("Process", folder.process.clone()),
                    ("Process export", folder.export.clone()),
                    ("Image", folder.source.clone()),
                    ("Capture kind", folder.capture_kind.clone()),
                    ("Made by", folder.tool.clone()),
                ] {
                    ui.label(RichText::new(k).color(MUTED));
                    ui.add(egui::Label::new(v).wrap());
                    ui.end_row();
                }
            });
        ui.label(RichText::new(format!("{}.", folder.wording)).strong());
        self.handover_section(ui, &folder);
        ui.collapsing(
            format!(
                "Handover results beside each object ({})",
                self.triage_jobs.len()
            ),
            |ui| self.handover_results_section(ui),
        );
        ui.horizontal_wrapped(|ui| {
            for (i, table) in folder.tables.iter().enumerate() {
                let label = format!("{} ({})", table.title, table.rows.len());
                if ui.selectable_label(self.triage_table == i, label).clicked() {
                    self.triage_table = i;
                }
            }
        });
        let index = self.triage_table.min(folder.tables.len().saturating_sub(1));
        let Some(table) = folder.tables.get(index) else {
            return;
        };
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(
                egui::TextEdit::singleline(&mut self.triage_filter)
                    .desired_width(280.0)
                    .hint_text("text in any column"),
            );
        });
        if self.triage_shown.0 != index || self.triage_shown.1 != self.triage_filter {
            self.triage_shown = (
                index,
                self.triage_filter.clone(),
                triageview::filter(table, &self.triage_filter),
            );
        }
        let shown = &self.triage_shown.2;
        ui.label(
            RichText::new(format!(
                "{} of {} rows shown",
                shown.len(),
                table.rows.len()
            ))
            .color(MUTED),
        );
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        egui::ScrollArea::horizontal()
            .id_salt(("triage_h", index))
            .show(ui, |ui| {
                ui.push_id(("triage_table", index), |ui| {
                    let mut builder = TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .max_scroll_height(420.0);
                    for c in &table.columns {
                        let width = if c == "string" || c == "detail" || c == "reason" {
                            420.0
                        } else {
                            150.0
                        };
                        builder = builder.column(TCol::initial(width).clip(true));
                    }
                    builder
                        .header(text_h, |mut h| {
                            for c in &table.columns {
                                h.col(|ui| {
                                    ui.strong(c);
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(text_h, shown.len(), |mut row| {
                                let cells = &table.rows[shown[row.index()]];
                                for cell in cells {
                                    row.col(|ui| {
                                        ui.add(egui::Label::new(cell.as_str()).truncate());
                                    });
                                }
                            });
                        });
                });
            });
        if table.title == "Not analysed" || table.rows.is_empty() {
            ui.add(egui::Label::new(RichText::new(&folder.not_analysed_note).color(WARN)).wrap());
        }
        for note in &folder.notes {
            ui.add(egui::Label::new(RichText::new(note).color(MUTED)).wrap());
        }
    }
}
