//! The External tools page.

use crate::app::*;

impl App {
    /// The External tools page: a path for each of
    /// Ghidra's analyzeHeadless, JADX and Java, each saved and checked by the command-line
    /// program's `reverse-tools`, which reads each tool's folder for its version and starts nothing.
    pub(in crate::app) fn tools_view(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("External tools").strong().size(15.0));
        ui.label(
            "The paths of the reverse-engineering tools I installed myself. Each is empty until I set it; the tool never searches for them. Save keeps a path in the command-line program's settings file and then checks every tool: whether the file is there, its version (read from the file beside it, not by running it) and its SHA-256. Nothing is started here. A handover is prepared and printed with reverse-handover --dry-run.",
        );
        ui.separator();
        let cli = ufviewer::launch::find_cli_here();
        let running = self
            .tools_job
            .as_ref()
            .is_some_and(|j| j.lock().unwrap().ended.is_none());
        if cli.is_none() {
            ui.label(
                RichText::new(format!(
                    "{} was not found: install with the setup wizard, or set UF_CLI to its path.",
                    ufviewer::launch::CLI_NAME
                ))
                .color(WARN),
            );
        }
        let ready = cli.is_some() && !running;
        let labels = [
            "Ghidra (support/analyzeHeadless)",
            "JADX (bin/jadx)",
            "Java (bin/java)",
        ];
        let mut run: Option<Vec<String>> = None;
        egui::Grid::new("tool_paths")
            .num_columns(3)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                for (i, tool) in ufviewer::launch::REVERSE_TOOLS.iter().enumerate() {
                    ui.label(labels[i]);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tool_paths[i])
                            .desired_width(420.0)
                            .hint_text("full path to the program"),
                    );
                    let path = self.tool_paths[i].trim().to_string();
                    if ui
                        .add_enabled(ready && !path.is_empty(), egui::Button::new("Save"))
                        .on_hover_text(
                            "Keep this path in the settings file, then check every tool.",
                        )
                        .clicked()
                    {
                        run = Some(ufviewer::launch::reverse_tools_args(Some((tool, &path))));
                    }
                    ui.end_row();
                }
            });
        ui.horizontal(|ui| {
            if ui
                .add_enabled(ready, egui::Button::new("Check"))
                .on_hover_text("Check each saved path. Reads files only; starts nothing.")
                .clicked()
            {
                run = Some(ufviewer::launch::reverse_tools_args(None));
            }
            if running {
                ui.spinner();
                ui.label("Checking...");
            }
        });
        if let (Some(args), Some(program)) = (run, &cli) {
            self.tools_job = Some(ufviewer::launch::start_cli(program, &args));
        }
        let Some(job) = &self.tools_job else {
            return;
        };
        let log = job.lock().unwrap();
        ui.separator();
        match &log.ended {
            Some(how) => ui.label(RichText::new(format!("reverse-tools {how}.")).strong()),
            None => {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(200));
                ui.label(RichText::new("Output so far:").strong())
            }
        };
        for line in &log.lines {
            ui.label(RichText::new(line).monospace().size(12.0));
        }
    }
}
