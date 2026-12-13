// Unbreakable Forensics: writes the functions, imports, strings and references to the API names of the
// program Ghidra has just analysed, as one JSON file, and does nothing else (decision 11 of
// the design for the hand-over to other tools). Arguments: the output file, then a file of names,
// one per line. Every string from the program is escaped; anything outside printable ASCII becomes a JSON
// unicode escape (backslash, u, four hex digits). A backslash-u in a comment would break the build: javac reads it.
//@category UnbreakableForensics

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.util.DefinedStringIterator;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

public class UFExport extends GhidraScript {

    static final String FORMAT = "unbreakableforensics-ghidra/1";
    static final int MAX_ROWS = 100000;
    static final int MAX_TEXT = 4096;
    static final int MAX_REFS = 1000;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Path out = Paths.get(args[0]);
        List<String> names = new ArrayList<>();
        if (args.length > 1) {
            for (String line : Files.readAllLines(Paths.get(args[1]), StandardCharsets.US_ASCII)) {
                if (!line.trim().isEmpty()) {
                    names.add(line.trim());
                }
            }
        }
        StringBuilder b = new StringBuilder();
        b.append("{\"format\": ").append(q(FORMAT));
        b.append(",\n\"language\": ").append(q(currentProgram.getLanguageID().toString()));
        b.append(",\n\"image_base\": ").append(q(currentProgram.getImageBase().toString()));
        boolean truncated = false;

        b.append(",\n\"functions\": [");
        int count = 0;
        FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
        while (functions.hasNext() && !monitor.isCancelled()) {
            Function f = functions.next();
            if (count == MAX_ROWS) {
                truncated = true;
                break;
            }
            b.append(count++ == 0 ? "\n" : ",\n");
            b.append("{\"entry\": ").append(q(f.getEntryPoint().toString()));
            b.append(", \"name\": ").append(q(f.getName()));
            b.append(", \"bytes\": ").append(f.getBody().getNumAddresses()).append("}");
        }
        b.append("]");

        b.append(",\n\"imports\": [");
        count = 0;
        FunctionIterator externals = currentProgram.getFunctionManager().getExternalFunctions();
        while (externals.hasNext() && !monitor.isCancelled()) {
            Function f = externals.next();
            if (count == MAX_ROWS) {
                truncated = true;
                break;
            }
            b.append(count++ == 0 ? "\n" : ",\n");
            String library = f.getExternalLocation() == null ? "" : f.getExternalLocation().getLibraryName();
            b.append("{\"name\": ").append(q(f.getName())).append(", \"library\": ").append(q(library)).append("}");
        }
        b.append("]");

        b.append(",\n\"strings\": [");
        StringBuilder api = new StringBuilder();
        count = 0;
        int apiCount = 0;
        for (Data data : DefinedStringIterator.forProgram(currentProgram)) {
            if (monitor.isCancelled()) {
                break;
            }
            if (count == MAX_ROWS) {
                truncated = true;
                break;
            }
            String value = StringDataInstance.getStringDataInstance(data).getStringValue();
            if (value == null) {
                continue;
            }
            Address at = data.getAddress();
            List<String> refs = new ArrayList<>();
            for (Reference r : getReferencesTo(at)) {
                if (refs.size() == MAX_REFS) {
                    truncated = true;
                    break;
                }
                refs.add(r.getFromAddress().toString());
            }
            b.append(count++ == 0 ? "\n" : ",\n");
            b.append("{\"address\": ").append(q(at.toString())).append(", \"text\": ").append(q(cut(value)));
            b.append(", \"referenced_from\": ").append(list(refs)).append("}");
            for (String name : names) {
                if (value.contains(name)) {
                    api.append(apiCount++ == 0 ? "\n" : ",\n");
                    api.append("{\"name\": ").append(q(name)).append(", \"string_at\": ").append(q(at.toString()));
                    api.append(", \"referenced_from\": ").append(list(refs)).append("}");
                }
            }
        }
        b.append("]");
        b.append(",\n\"api_names\": [").append(api).append("]");
        b.append(",\n\"api_names_basis\": ").append(q("a defined string holding the name; not a call"));
        b.append(",\n\"truncated\": ").append(truncated);
        b.append(",\n\"cancelled\": ").append(monitor.isCancelled());
        b.append("\n}\n");
        Files.write(out, b.toString().getBytes(StandardCharsets.US_ASCII));
    }

    static String cut(String value) {
        return value.length() > MAX_TEXT ? value.substring(0, MAX_TEXT) : value;
    }

    static String list(List<String> values) {
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) {
            b.append(i == 0 ? "" : ", ").append(q(values.get(i)));
        }
        return b.append("]").toString();
    }

    static String q(String value) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c >= 0x20 && c < 0x7f) {
                b.append(c);
            } else {
                b.append(String.format("\\u%04x", (int) c));
            }
        }
        return b.append('"').toString();
    }
}
