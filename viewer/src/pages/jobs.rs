//! The Jobs page.

use crate::app::*;

impl App {
    /// The Jobs panel (design section 3, item 2): each job's state, step, time taken and the
    /// program's own output; a running job can be cancelled.
    pub(in crate::app) fn jobs_view(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new("Jobs").strong().size(15.0));
        ui.label("Jobs started from this window. The rest of the viewer can be used while they run. A cancelled or failed job leaves what it wrote so far in its folder; nothing is deleted.");
        ui.separator();
        if self.jobs.is_empty() {
            ui.label(RichText::new("No jobs yet. Start one from a process page.").color(MUTED));
            return;
        }
        let mut any_running = false;
        let mut open = None;
        let mut open_triage = None;
        for (i, job) in self.jobs.iter().enumerate().rev() {
            let mut log = job.log.lock().unwrap();
            let state = match &log.ended {
                Some(how) => how.clone(),
                None => {
                    any_running = true;
                    format!("running, step {} of {}", log.step, log.steps)
                }
            };
            ui.horizontal(|ui| {
                ui.label(RichText::new(&job.title).strong());
                ui.label(format!("{state}, {} s", job.started.elapsed().as_secs()));
                if log.ended.is_none() && !log.cancel && ui.button("Cancel").clicked() {
                    log.cancel = true;
                }
                if ui.button("Open folder").clicked() {
                    open = Some(job.folder.clone());
                }
                let triage = job.folder.join("triage");
                if log.ended.as_deref() == Some("finished")
                    && triage.join("triage.json").is_file()
                    && ui.button("Open triage").clicked()
                {
                    open_triage = Some(triage);
                }
            });
            ui.label(
                RichText::new(job.folder.display().to_string())
                    .monospace()
                    .color(MUTED),
            );
            egui::CollapsingHeader::new(format!("Output ({} lines)", log.lines.len()))
                .id_salt(("job_output", i))
                .show(ui, |ui| {
                    for line in &log.lines {
                        ui.label(RichText::new(line).monospace().size(12.0));
                    }
                });
            ui.separator();
        }
        if any_running {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(500));
        }
        if let Some(folder) = open {
            if let Err(e) = open_in_os(&folder) {
                self.message = format!("Could not open {}: {e}", folder.display());
            }
        }
        if let Some(folder) = open_triage {
            self.triage_path = folder.display().to_string();
            self.open_triage_folder();
            self.view = View::Triage;
        }
    }
}
