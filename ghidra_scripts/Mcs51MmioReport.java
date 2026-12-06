// Export decoded DPTR loads, MOVX accesses, Keil helper writes and candidate functions.
// @category Firmware.MCS51

import firmware.mcs51.KeilRuntime;
import firmware.mcs51.KeilSwitchTable;
import firmware.mcs51.Mcs51Code;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/** Static evidence report; unknown dynamic DPTR values and bank mappings are not inferred. */
public class Mcs51MmioReport extends GhidraScript {
    private static final int DPTR_LOAD = 0x90;
    private static final int MOVX_READ = 0xe0;
    private static final int MOVX_WRITE = 0xf0;

    private record Access(Address load, Address instruction, String function, int dptr,
            String operation, String evidence) {
    }

    @Override
    public void run() throws Exception {
        final AddressSpace code = currentProgram.getAddressFactory().getAddressSpace("CODE");
        if (code == null || !currentProgram.getLanguageID().toString().startsWith("8051:")) {
            throw new IllegalArgumentException("Expected an MCS-51 program");
        }
        final var block = currentProgram.getMemory().getBlock(code.getAddress(0));
        if (block == null || !block.isInitialized() || block.getSize() > 0x10000) {
            throw new IllegalArgumentException("Expected a mapped 64 KiB or smaller CODE image at zero");
        }
        final String[] args = getScriptArgs();
        final Path output = args.length == 0 ? askDirectory("Report directory", "Select").toPath()
                : Path.of(args[0]);
        Files.createDirectories(output);
        if (Files.exists(output.resolve("access.tsv")) || Files.exists(output.resolve("dptr.tsv"))) {
            throw new IOException("Report directory already contains a previous report");
        }
        if (args.length > 1 && !"-".equals(args[1])) {
            importLabels(Path.of(args[1]));
        }
        final byte[] image = new byte[(int) block.getSize()];
        currentProgram.getMemory().getBytes(code.getAddress(0), image);
        final Map<Integer, KeilRuntime.Transfer> helpers = new TreeMap<>();
        for (final KeilRuntime.Transfer transfer : KeilRuntime.transfers(image)) {
            helpers.put(transfer.address(), transfer);
        }
        exportCompilerTables(output, code, image, helpers);
        final List<Access> accesses = collect(output, helpers);
        summarize(output, accesses, List.of(args).contains("--all-functions"));
        exportCallGraph(output);
        if (List.of(args).contains("--bank0-xrefs")) {
            addXdataReferences(accesses);
        }
        println("Recorded " + accesses.size() + " static MOVX/helper accesses");
    }

    private void exportCompilerTables(final Path output, final AddressSpace code, final byte[] image,
            final Map<Integer, KeilRuntime.Transfer> helpers) throws IOException {
        final var listing = currentProgram.getListing();
        try (BufferedWriter rows = Files.newBufferedWriter(output.resolve("switches.tsv"))) {
            rows.write("helper\tcall\tcase\ttarget\tstatus\n");
            for (final int helper : KeilSwitchTable.helpers(image)) {
                for (final KeilSwitchTable.Table table : KeilSwitchTable.tables(image, helper)) {
                    final var data = listing.getDataAt(code.getAddress(table.call() + 3));
                    final String status = data != null && data.isDefined()
                            && data.getMaxAddress().getOffset() == table.end() - 1
                            ? "defined" : "candidate";
                    for (final KeilSwitchTable.Case entry : table.cases()) {
                        writeRow(rows, hex(helper), hex(table.call()), hex(entry.selector()),
                                hex(entry.target()), status);
                    }
                    writeRow(rows, hex(helper), hex(table.call()), "default",
                            hex(table.defaultTarget()), status);
                }
            }
        }
        try (BufferedWriter rows = Files.newBufferedWriter(output.resolve("helpers.tsv"))) {
            rows.write("pc\trole\twidth\tdptr_advance\tknown_function\n");
            for (final KeilRuntime.Transfer transfer : helpers.values()) {
                final String role = transfer.inlineLiteral() ? "inline_dword" : transfer.read() ? "read" : "write";
                writeRow(rows, hex(transfer.address()), role, Integer.toString(transfer.width()),
                        Integer.toString(transfer.advance()),
                        Boolean.toString(getFunctionAt(code.getAddress(transfer.address())) != null));
            }
            for (final int helper : KeilSwitchTable.helpers(image)) {
                writeRow(rows, hex(helper), "switch_u8", "-", "-",
                        Boolean.toString(getFunctionAt(code.getAddress(helper)) != null));
            }
        }
    }

    private void importLabels(final Path path) throws Exception {
        final AddressSpace xdata = currentProgram.getAddressFactory().getAddressSpace("EXTMEM");
        for (final String line : Files.readAllLines(path)) {
            monitor.checkCancelled();
            final String[] fields = line.strip().split("\\s+");
            if (fields.length < 2 || !fields[1].startsWith("EXTMEM:")) {
                continue;
            }
            final Address address = xdata.getAddress(Long.parseLong(fields[1].substring(7), 16));
            if (currentProgram.getSymbolTable().getGlobalSymbol(fields[0], address) == null) {
                createLabel(address, fields[0], false, SourceType.ANALYSIS);
            }
        }
    }

    private List<Access> collect(final Path output, final Map<Integer, KeilRuntime.Transfer> helpers) throws Exception {
        final List<Access> accesses = new ArrayList<>();
        try (BufferedWriter loads = Files.newBufferedWriter(output.resolve("dptr.tsv"))) {
            loads.write("pc\tfunction\tdptr\taccess_count\n");
            for (final Instruction instruction : currentProgram.getListing().getInstructions(true)) {
                monitor.checkCancelled();
                final byte[] bytes = instruction.getBytes();
                if (bytes.length == 3 && Byte.toUnsignedInt(bytes[0]) == DPTR_LOAD) {
                    final int pointer = Byte.toUnsignedInt(bytes[1]) * 256 + Byte.toUnsignedInt(bytes[2]);
                    final Function owner = getFunctionContaining(instruction.getAddress());
                    final String function = owner == null ? "-" : owner.getEntryPoint().toString();
                    final int before = accesses.size();
                    trace(instruction, pointer, function, helpers, accesses);
                    writeRow(loads, instruction.getAddress().toString(), function, hex(pointer),
                            Integer.toString(accesses.size() - before));
                }
            }
        }
        return accesses;
    }

    private void trace(final Instruction load, final int pointer, final String function,
            final Map<Integer, KeilRuntime.Transfer> helpers, final List<Access> accesses) throws Exception {
        int dptr = pointer;
        Address next = load.getFallThrough();
        while (next != null) {
            monitor.checkCancelled();
            final Instruction instruction = currentProgram.getListing().getInstructionAt(next);
            if (instruction == null) {
                break;
            }
            final byte[] bytes = instruction.getBytes();
            final int opcode = Byte.toUnsignedInt(bytes[0]);
            if (opcode == DPTR_LOAD) {
                break;
            }
            if (opcode == MOVX_READ || opcode == MOVX_WRITE) {
                accesses.add(new Access(load.getAddress(), next, function, dptr,
                        opcode == MOVX_READ ? "R" : "W", "MOVX"));
            } else {
                final KeilRuntime.Transfer helper = transferHelper(instruction, helpers);
                if (helper != null) {
                    for (int offset = 0; offset < helper.width(); offset++) {
                        accesses.add(new Access(load.getAddress(), next, function, (dptr + offset) & 0xffff,
                                helper.read() ? "R" : "W", helper.inlineLiteral() ? "KeilInline" : "KeilMOVX"));
                    }
                    if (helper.advance() < 0 || !instruction.getFlowType().isCall()) {
                        break;
                    }
                    dptr = (dptr + helper.advance()) & 0xffff;
                    next = instruction.getFallThrough();
                    continue;
                }
            }
            final var updated = Mcs51Code.pointerAfter(dptr, bytes);
            if (updated.isEmpty()) {
                break;
            }
            dptr = updated.getAsInt();
            if (instruction.getFlowType().isCall() || instruction.getFlowType().isJump()
                    || instruction.getFlowType().isTerminal()) {
                break;
            }
            next = instruction.getFallThrough();
        }
    }

    private static KeilRuntime.Transfer transferHelper(final Instruction instruction,
            final Map<Integer, KeilRuntime.Transfer> helpers) {
        if (!instruction.getFlowType().isCall() && !instruction.getFlowType().isJump()) {
            return null;
        }
        final Address[] targets = instruction.getFlows();
        return targets.length == 1 ? helpers.get((int) targets[0].getOffset()) : null;
    }

    private void addXdataReferences(final List<Access> accesses) throws Exception {
        final AddressSpace xdata = currentProgram.getAddressFactory().getAddressSpace("EXTMEM");
        final var references = currentProgram.getReferenceManager();
        for (final Access access : accesses) {
            monitor.checkCancelled();
            final Address destination = xdata.getAddress(access.dptr());
            final boolean read = "R".equals(access.operation());
            final int operand = "MOVX".equals(access.evidence()) ? (read ? 1 : 0) : Reference.MNEMONIC;
            references.addMemoryReference(access.instruction(), destination,
                    read ? RefType.READ : RefType.WRITE, SourceType.ANALYSIS, operand);
        }
    }

    private void summarize(final Path output, final List<Access> accesses, final boolean allFunctions)
            throws Exception {
        final Map<Integer, Set<String>> owners = new TreeMap<>();
        final Map<String, Integer> scores = new TreeMap<>();
        try (BufferedWriter rows = Files.newBufferedWriter(output.resolve("access.tsv"))) {
            rows.write("load_pc\tpc\tfunction\tdptr\toperation\tevidence\n");
            for (final Access access : accesses) {
                writeRow(rows, access.load().toString(), access.instruction().toString(), access.function(), hex(access.dptr()),
                        access.operation(), access.evidence());
                owners.computeIfAbsent(access.dptr(), key -> new TreeSet<>()).add(access.function());
                if (access.dptr() >= 0x9000 && access.dptr() < 0xf000 && !"-".equals(access.function())) {
                    scores.merge(access.function(), 1, Integer::sum);
                }
            }
        }
        try (BufferedWriter rows = Files.newBufferedWriter(output.resolve("mmio.tsv"))) {
            rows.write("dptr\tfunction_count\tfunctions\n");
            for (final var entry : owners.entrySet()) {
                writeRow(rows, hex(entry.getKey()), Integer.toString(entry.getValue().size()),
                        String.join(",", entry.getValue()));
            }
        }
        if (allFunctions) {
            for (final Function function : currentProgram.getFunctionManager().getFunctions(true)) {
                scores.putIfAbsent(function.getEntryPoint().toString(), 0);
            }
        }
        exportFunctions(output, scores);
    }

    private void exportCallGraph(final Path output) throws Exception {
        try (BufferedWriter rows = Files.newBufferedWriter(output.resolve("callgraph.tsv"))) {
            rows.write("caller\tcallee\n");
            for (final Function caller : currentProgram.getFunctionManager().getFunctions(true)) {
                monitor.checkCancelled();
                final List<Function> callees = new ArrayList<>(caller.getCalledFunctions(monitor));
                callees.sort(Comparator.comparing(Function::getEntryPoint));
                for (final Function callee : callees) {
                    writeRow(rows, caller.getEntryPoint().toString(), callee.getEntryPoint().toString());
                }
            }
        }
    }

    private void exportFunctions(final Path output, final Map<String, Integer> scores) throws Exception {
        final List<Map.Entry<String, Integer>> ranked = new ArrayList<>(scores.entrySet());
        ranked.sort(Map.Entry.comparingByValue(Comparator.reverseOrder()));
        final DecompInterface decompiler = new DecompInterface();
        try (BufferedWriter rows = Files.newBufferedWriter(output.resolve("functions.tsv"))) {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IOException("Unable to initialize Ghidra decompiler");
            }
            rows.write("function\tscore\tname\tstatus\n");
            for (final var entry : ranked) {
                monitor.checkCancelled();
                final Function function = getFunctionAt(toAddr(entry.getKey()));
                if (function == null) {
                    continue;
                }
                final var result = decompiler.decompileFunction(function, 30, monitor);
                final boolean complete = result.decompileCompleted();
                writeRow(rows, entry.getKey(), Integer.toString(entry.getValue()), function.getName(),
                        complete ? "OK" : "FAILED");
                if (complete) {
                    Files.writeString(output.resolve("CODE_" + Long.toHexString(function.getEntryPoint().getOffset())
                            + ".c"), result.getDecompiledFunction().getC());
                }
            }
        } finally {
            decompiler.dispose();
        }
    }

    private static String hex(final int value) {
        return String.format(java.util.Locale.ROOT, "%04x", value);
    }

    private static void writeRow(final BufferedWriter writer, final String... columns) throws IOException {
        writer.write(String.join("\t", columns));
        writer.newLine();
    }
}
