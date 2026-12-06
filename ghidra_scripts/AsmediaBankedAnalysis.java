// Resolve ASMedia ASM2464 banked far-call veneers against an original update image.
// @category Firmware.MCS51

import firmware.mcs51.AsmediaBankCalls;
import firmware.mcs51.AsmediaImage;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/** Seed only the correct bank's entry points and export explicit cross-bank call edges. */
public class AsmediaBankedAnalysis extends GhidraScript {
    @Override
    public void run() throws Exception {
        final String[] args = getScriptArgs();
        final Path original = args.length == 0 ? askFile("Original ASM2464 update image", "Open").toPath()
                : Path.of(args[0]);
        final int bank = args.length < 2 ? askInt("Imported bank", "0 or 1") : Integer.parseInt(args[1]);
        final Path output = args.length < 3 ? askDirectory("New report directory", "Select").toPath()
                : Path.of(args[2]);
        if (Files.size(original) != AsmediaImage.IMAGE_SIZE) {
            throw new IllegalArgumentException("Unexpected original container size");
        }
        final byte[] image = AsmediaImage.bank(Files.readAllBytes(original), bank);
        final AddressSpace code = currentProgram.getAddressFactory().getAddressSpace("CODE");
        verifyImage(code, image);
        final List<AsmediaBankCalls.Veneer> veneers = AsmediaBankCalls.discover(image);
        if (veneers.isEmpty()) {
            throw new IllegalArgumentException("No verified ASMedia far-call table");
        }
        Files.createDirectories(output);
        if (Files.exists(output.resolve("bank_veneers.tsv")) || Files.exists(output.resolve("bank_calls.tsv"))) {
            throw new IOException("Report directory already contains a bank report");
        }
        final List<String> statuses = seed(code, bank, veneers);
        analyzeChanges(currentProgram);
        exportVeneers(code, bank, veneers, statuses, output);
        exportCalls(code, bank, veneers, output);
    }

    private void verifyImage(final AddressSpace code, final byte[] expected) throws Exception {
        if (code == null || !currentProgram.getLanguageID().toString().startsWith("8051:")) {
            throw new IllegalArgumentException("Expected an MCS-51 program");
        }
        final var block = currentProgram.getMemory().getBlock(code.getAddress(0));
        if (block == null || !block.isInitialized() || block.getSize() != expected.length) {
            throw new IllegalArgumentException("Imported bank size mismatch");
        }
        final byte[] actual = new byte[expected.length];
        currentProgram.getMemory().getBytes(code.getAddress(0), actual);
        if (!Arrays.equals(actual, expected)) {
            throw new IllegalArgumentException("Imported CODE bytes do not match selected bank");
        }
    }

    private List<String> seed(final AddressSpace code, final int bank,
            final List<AsmediaBankCalls.Veneer> veneers) throws Exception {
        final List<String> statuses = new ArrayList<>();
        for (final AsmediaBankCalls.Veneer veneer : veneers) {
            monitor.checkCancelled();
            final Address entry = code.getAddress(veneer.address());
            final String label = "far_bank" + veneer.bank() + "_" + hex(veneer.target());
            if (currentProgram.getSymbolTable().getGlobalSymbol(label, entry) == null) {
                createLabel(entry, label, false, SourceType.ANALYSIS);
            }
            statuses.add(veneer.bank() == bank ? seedTarget(code.getAddress(veneer.target())) : "other_bank");
        }
        return List.copyOf(statuses);
    }

    private void exportVeneers(final AddressSpace code, final int bank,
            final List<AsmediaBankCalls.Veneer> veneers, final List<String> statuses, final Path output)
            throws Exception {
        int resolved = 0;
        int local = 0;
        try (BufferedWriter rows = Files.newBufferedWriter(output.resolve("bank_veneers.tsv"),
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            rows.write("veneer\tdispatcher\ttarget_bank\ttarget\tseed_status\tfinal_status\n");
            for (int index = 0; index < veneers.size(); index++) {
                monitor.checkCancelled();
                final AsmediaBankCalls.Veneer veneer = veneers.get(index);
                String status = "other_bank";
                if (veneer.bank() == bank) {
                    local++;
                    final boolean exists = getFunctionAt(code.getAddress(veneer.target())) != null;
                    status = exists ? "resolved" : "unresolved";
                    if (exists) {
                        resolved++;
                    }
                }
                row(rows, hex(veneer.address()), hex(veneer.dispatcher()), Integer.toString(veneer.bank()),
                        hex(veneer.target()), statuses.get(index), status);
            }
        }
        println("Resolved " + veneers.size() + " veneers; local entry functions " + resolved + "/" + local);
    }

    private String seedTarget(final Address address) throws Exception {
        if (getFunctionAt(address) != null) {
            return "existing";
        }
        if (getFunctionContaining(address) != null) {
            return "overlap_function";
        }
        final var listing = currentProgram.getListing();
        final var data = listing.getDefinedDataContaining(address);
        if (data != null) {
            return "defined_data";
        }
        final Instruction containing = listing.getInstructionContaining(address);
        if (containing != null && !containing.getAddress().equals(address)) {
            return "overlap_instruction";
        }
        if (containing == null) {
            disassemble(address);
        }
        final Function function = createFunction(address, null);
        return function == null ? "unresolved" : "created";
    }

    private void exportCalls(final AddressSpace code, final int bank,
            final List<AsmediaBankCalls.Veneer> veneers, final Path output) throws IOException {
        try (BufferedWriter rows = Files.newBufferedWriter(output.resolve("bank_calls.tsv"),
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            rows.write("view_bank\tcaller_region\tcaller\tcallsite\tveneer\ttarget_bank\ttarget\tflow\n");
            for (final AsmediaBankCalls.Veneer veneer : veneers) {
                for (final var reference : getReferencesTo(code.getAddress(veneer.address()))) {
                    if (!reference.getReferenceType().isCall() && !reference.getReferenceType().isJump()) {
                        continue;
                    }
                    final Address site = reference.getFromAddress();
                    final Function owner = getFunctionContaining(site);
                    row(rows, Integer.toString(bank), site.getOffset() < 0x8000 ? "shared" : Integer.toString(bank),
                            owner == null ? "-" : owner.getEntryPoint().toString(), site.toString(),
                            hex(veneer.address()), Integer.toString(veneer.bank()), hex(veneer.target()),
                            reference.getReferenceType().toString());
                }
            }
        }
    }

    private static String hex(final int value) {
        return String.format(Locale.ROOT, "%04x", value);
    }

    private static void row(final BufferedWriter writer, final String... fields) throws IOException {
        writer.write(String.join("\t", fields));
        writer.newLine();
    }
}
