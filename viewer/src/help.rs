//! The texts behind the viewer's info circles (from 1.0.0): one short paragraph per view and per
//! Inspector section, in plain words. Each says what the screen shows and what it does not show.

/// (topic, text). Topics are the view names in the navigation and the Inspector's section titles.
pub const TOPICS: &[(&str, &str)] = &[
    ("Overview", "The run this bundle came from, whether the bundle and the image still match their recorded SHA-256 values, and counts of what was found. A matching hash shows the file is unchanged since it was hashed, not that its contents are true."),
    ("Findings", "Every candidate the finders recorded, one row each, with where it sits in memory. A candidate passed a finder's layout checks; it is not proof that anything happened. Filters only hide rows; nothing is deleted, and Export CSV writes every matching row."),
    ("Messages", "SMS PDUs grouped by sender, and rows of Android's SMS table grouped by the other party. A received SMS-DELIVER PDU is a received message; the service centre is shown on its own line and is never the sender or recipient. Times are the times written in each record."),
    ("Timeline", "Findings whose own record holds a time, counted per UTC day. The time is the one written in the record, not proof of when anything happened."),
    ("Map", "Position records with usable coordinates. A cached or network-guessed position looks the same as a measured one, and a record shows the phone held that position at some time, not when."),
    ("Processes", "The process list the RAM map read from the kernel's own records, with the findings in each process's memory. Only kernels the RAM map has been checked against give a list. Selecting a process opens its page: parent chain (click a parent to go to it), started-from file, package guessed from the name, age with its basis, open files and indicators. Unknown values say why."),
    ("Threat checks", "Fixed-rule checks for signs of root or kernel tampering. Each is an indicator to look into, not proof; a rooted test phone is expected to trigger some, and known root tools are labelled. The capture went through the captured system's own kernel, which a rootkit could have changed."),
    ("Kernel code", "Kernel code runs that differ from a clean copy of the same build and are not explained, clean, predicted and RAM side by side. A possible inline hook is a shape, not proof. Pointer authentication removed (NOP where the clean kernel has PACIASP or AUTIASP) does not say who made the change. Unknown is expected where a boot-time record cannot be read."),
    ("Hook triage", "A reverse-hook folder: each possible inline hook's function as the clean kernel has it, as predicted and as it was in RAM, and each hop from its target, with virtual and physical addresses. Files are checked against SHA256SUMS first. A shape is not proof, and the page does not say who placed a hook."),
    ("Process triage", "A reverse-process folder: the code objects of one process export, sensitive API references, indicator file matches, references, strings and what was not analysed, one table at a time with a filter. Files are checked against SHA256SUMS first. Every row is an indicator to investigate; a reference is not a call."),
    ("Compare runs", "A compare-runs folder: the differences between the saved outputs of two runs of the same phone, as a table with a filter. Files are checked against SHA256SUMS first. A difference is a difference between two readings; it does not say what happened between them or why."),
    ("Channels", "A channels folder: the same file, pipe, socket pair or shared-memory object open in two processes, and Binder references to nodes another process owns, each with its kernel record address. A channel that exists is not a sign that anything passed through it; an owner the records do not name is unknown."),
    ("Memory map", "Every page of physical memory by what the kernel used it for. Pages the kernel's records do not explain are shown as not explained, not guessed. Where the memory went groups the pages by the owner the kernel's records name, never by kind of data; the page explorer opens one square of the map down to every page and its bytes."),
    ("Search", "Your own search of the RAM image's bytes, in the forms you choose. Hits are byte matches only."),
    ("Raw data", "The image's bytes as hex and text, read-only. Addresses are physical where the LiME file records them."),
    ("Phone storage", "Files collected from the phone's storage and the records read from them, when a phone run was combined with this RAM run."),
    ("Images & media", "Pictures carved from memory (labelled as such, with the saved file), image files listed in a phone storage run, and image paths found by the finders in RAM. A carved picture passed structure checks; it may be a thumbnail or a cached copy."),
    ("Passwords & logins", "Password, PIN, token and user-name field values the keyboard finder recorded. They are shown only when you choose to show them."),
    ("RAM and storage", "Values found both in RAM and in the phone's storage, linked by fixed matching rules. A link shows the same value in both places, not that they are the same record."),
    ("Sources", "Every file the bundle was built from, with its SHA-256, so each finding can be traced back to the row it came from."),
    ("Rebuild in emulator", "Builds an Android emulator from a combined run. Preview commands first; nothing is created until you confirm."),
    ("External tools", "The paths of Ghidra's analyzeHeadless, JADX and Java, which you install yourself. Save keeps a path; Check reads each tool's folder for its version and SHA-256. Nothing is started from this page."),
    ("Jobs", "Jobs started from this window, such as Start reverse engineering on a process: each with its state, step, time taken and the program's own output. A job can be cancelled; what it wrote so far stays in its folder."),
    ("What this is", "Mechanical readings of the value's own text, for example a web address as its site and search words, a time number as a UTC date, or encoded text decoded. They do not say the value is genuine."),
    ("Assessment", "The run report's verdict from fixed rules: where the bytes sit, whether the text reads as text and, for SMS, whether the time and sender are ones phones use. Believable means every check agreed, not that the value is proven."),
    ("Suggested tags", "Tags worked out by fixed rules, for example a believable message or a value two finders found. They are suggestions to help you review; nothing is tagged until you accept one."),
    ("Tag and note", "Your own label and note for this finding. They are saved in viewer-tags.json beside the bundle, never in the bundle or the image."),
    ("Found in", "Which finder recorded the row, from which file and row, and the SHA-256 of that file."),
    ("Where in memory", "The physical address of the bytes and what the RAM map says that page held. A process is named only when the kernel's records name one."),
];

/// The text for a topic; empty when there is none.
pub fn text(topic: &str) -> &'static str {
    TOPICS
        .iter()
        .find(|(t, _)| *t == topic)
        .map(|(_, h)| *h)
        .unwrap_or("")
}

/// The longest status text shown whole in the status bar.
pub const STATUS_SHORT_MAX: usize = 110;

/// The status bar's short form of a message: its first sentence, cut at a word if that is still too
/// long. The second value is true when text was left out, so the caller can offer the full text on
/// hover.
pub fn status_short(message: &str) -> (String, bool) {
    let text = message.trim();
    let mut end = text.len();
    for (i, c) in text.char_indices() {
        if c == '.' || c == '\n' {
            let next = text[i + c.len_utf8()..].chars().next();
            if c == '\n' || next.is_none_or(char::is_whitespace) {
                end = i;
                break;
            }
        }
    }
    let first = text[..end].trim_end();
    let mut short = first.to_string();
    if short.chars().count() > STATUS_SHORT_MAX {
        let cut: String = short.chars().take(STATUS_SHORT_MAX).collect();
        let cut = match cut.rfind(' ') {
            Some(i) if i > STATUS_SHORT_MAX / 2 => cut[..i].to_string(),
            _ => cut,
        };
        short = format!("{}...", cut.trim_end());
    } else if end < text.len() && text[end..].starts_with('.') {
        short.push('.');
    }
    let shortened = end < text.len() && text[end..].trim() != "." || short.ends_with("...");
    (short, shortened)
}

/// A comma-joined list with a space after each comma, as the bundle's meta rows hold them without.
pub fn spaced_list(list: &str) -> String {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}
