//! The Rebuild in emulator page.

use crate::app::*;

impl App {
    /// The Rebuild in emulator tab: what it does, whether this bundle can be rebuilt,
    /// a dry run that only prints the commands, the real rebuild, and their output.
    pub(in crate::app) fn rebuild_view(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Rebuild in emulator").strong().size(15.0));
        ui.label(
            "This makes a new Android Studio emulator with the phone's Android version and RAM size, copies the collected app files into it and starts it. It is a reconstruction from copies, not the phone: a RAM image cannot be run in an emulator, so the programs that were running are listed (running-at-capture.csv), not started. The phone run and the RAM run are only read, and it refuses to write to any device that is not the new emulator. Android Studio, its command-line tools (avdmanager) and a Google APIs system image are needed.",
        );
        ui.separator();
        let bundle = PathBuf::from(self.bundle_path.trim());
        let blocker = ufviewer::launch::rebuild_blocker(&bundle);
        let cli = ufviewer::launch::find_cli_here();
        match (&blocker, &cli) {
            (Some(why), _) => {
                ui.label(RichText::new(why).color(WARN));
            }
            (None, None) => {
                ui.label(
                    RichText::new(format!(
                        "{} was not found: install with the setup wizard, or set UF_CLI to its path.",
                        ufviewer::launch::CLI_NAME
                    ))
                    .color(WARN),
                );
            }
            (None, Some(p)) => {
                ui.label(
                    RichText::new(format!("Ready. Program: {}", p.display())).color(theme::OK),
                );
            }
        }
        let running = self
            .rebuild_job
            .as_ref()
            .is_some_and(|j| j.lock().unwrap().ended.is_none());
        let ready = blocker.is_none() && cli.is_some() && !running;
        let mut start: Option<bool> = None;
        ui.horizontal(|ui| {
            if ui
                .add_enabled(ready, egui::Button::new("Preview commands (dry run)"))
                .on_hover_text(
                    "Print every command the rebuild would run. Nothing is created or started.",
                )
                .clicked()
            {
                start = Some(true);
            }
            if ui
                .add_enabled(
                    ready && !self.rebuild_confirm,
                    egui::Button::new("Start rebuild..."),
                )
                .clicked()
            {
                self.rebuild_confirm = true;
            }
            if running {
                ui.spinner();
                ui.label("Running...");
            }
        });
        if self.rebuild_confirm {
            egui::Frame::new()
                .stroke(Stroke::new(1.0, WARN))
                .corner_radius(6.0)
                .inner_margin(10.0)
                .show(ui, |ui| {
                    ui.label(
                        "This creates a new emulator in a rebuild-<date>-<time> folder inside the RAM run and starts it on this PC. Existing emulators and the phone are not touched.",
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Start rebuild").clicked() {
                            start = Some(false);
                            self.rebuild_confirm = false;
                        }
                        if ui.button("Cancel").clicked() {
                            self.rebuild_confirm = false;
                        }
                    });
                });
        }
        if let (Some(dry_run), Some(program)) = (start, &cli) {
            self.rebuild_job = Some(ufviewer::launch::start_rebuild(program, &bundle, dry_run));
        }
        let Some(job) = &self.rebuild_job else {
            return;
        };
        let log = job.lock().unwrap();
        ui.separator();
        match &log.ended {
            Some(how) => ui.label(RichText::new(format!("Rebuild {how}.")).strong()),
            None => {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(200));
                ui.label(RichText::new("Output so far:").strong())
            }
        };
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for line in &log.lines {
                    ui.label(RichText::new(line).monospace().size(12.0));
                }
            });
    }
}
