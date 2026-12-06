// Recover MCS-51 interrupt vectors, C51 inline literals and switch tables.
// @category Firmware.MCS51

import firmware.mcs51.KeilRuntime;
import firmware.mcs51.KeilSwitchTable;
import firmware.mcs51.Mcs51Code;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.util.List;

/** Recover compiler constructs and entry points without overwriting user annotations. */
public class Mcs51FirmwareAnalysis extends GhidraScript {
    private static final int[] VECTORS = {0, 3, 11, 19, 27, 35, 43, 51};

    @Override
    public void run() throws Exception {
        final AddressSpace code = currentProgram.getAddressFactory().getAddressSpace("CODE");
        if (code == null || !currentProgram.getLanguageID().toString().startsWith("8051:")) {
            throw new IllegalArgumentException("Expected an MCS-51 program");
        }
        final Address start = code.getAddress(0);
        final var block = currentProgram.getMemory().getBlock(start);
        if (block == null || !block.isInitialized() || block.getSize() > 0x10000) {
            throw new IllegalArgumentException("Expected a mapped 64 KiB or smaller CODE image at zero");
        }
        final byte[] image = new byte[(int) block.getSize()];
        currentProgram.getMemory().getBytes(start, image);
        seedVectors(code, image);
        analyzeChanges(currentProgram);
        recoverLiterals(code, image);
        recoverSwitches(code, image);
        analyzeChanges(currentProgram);
        println("Functions: " + currentProgram.getFunctionManager().getFunctionCount());
    }

    private void seedVectors(final AddressSpace code, final byte[] image) throws Exception {
        for (final int vector : VECTORS) {
            monitor.checkCancelled();
            final var jump = Mcs51Code.jumpTarget(image, vector);
            if (jump.isEmpty()) {
                continue;
            }
            final int target = jump.getAsInt();
            final Address entry = code.getAddress(vector);
            final Address destination = code.getAddress(target);
            disassemble(entry);
            disassemble(destination);
            if (getFunctionContaining(destination) == null) {
                createFunction(destination, null);
            }
            println("Vector " + entry + " -> " + destination);
        }
    }

    private void recoverLiterals(final AddressSpace code, final byte[] image) throws Exception {
        final List<Integer> helpers = KeilRuntime.inlineCopies(image);
        if (helpers.size() != 1) {
            println("Inline DWORD helper candidates: " + helpers);
            return;
        }
        final Address helper = code.getAddress(helpers.getFirst());
        final var listing = currentProgram.getListing();
        int recovered = 0;
        for (final var reference : getReferencesTo(helper)) {
            monitor.checkCancelled();
            final Instruction call = listing.getInstructionAt(reference.getFromAddress());
            if (call == null || !reference.getReferenceType().isCall() || call.getLength() != 3) {
                continue;
            }
            final Address literal = call.getAddress().add(3);
            final Address end = literal.add(3);
            if (end.getOffset() >= image.length || !defineInline(literal, end, DWordDataType.dataType)) {
                continue;
            }
            final Address resume = end.add(1);
            if (resume.getOffset() < image.length) {
                call.setFallThrough(resume);
                disassemble(resume);
            }
            recovered++;
        }
        println("Recovered inline DWORDs: " + recovered);
    }

    private void recoverSwitches(final AddressSpace code, final byte[] image) throws Exception {
        final List<Integer> helpers = KeilSwitchTable.helpers(image);
        if (helpers.size() != 1) {
            println("Switch helper candidates: " + helpers);
            return;
        }
        final int helper = helpers.getFirst();
        int recovered = 0;
        for (final KeilSwitchTable.Table table : KeilSwitchTable.tables(image, helper)) {
            monitor.checkCancelled();
            if (applySwitch(code, table)) {
                recovered++;
            }
        }
        println("Recovered Keil switch tables: " + recovered);
    }

    private boolean applySwitch(final AddressSpace code, final KeilSwitchTable.Table table)
            throws Exception {
        final Address call = code.getAddress(table.call());
        final Address start = call.add(3);
        final Address end = code.getAddress(table.end() - 1);
        final var listing = currentProgram.getListing();
        if (listing.getInstructionAt(call) == null && listing.isUndefined(call, call.add(2))) {
            disassemble(call);
        }
        final Instruction instruction = listing.getInstructionAt(call);
        if (instruction == null || !instruction.getFlowType().isCall()) {
            return false;
        }
        final var type = new ArrayDataType(ByteDataType.dataType, table.end() - table.call() - 3, 1);
        if (!defineInline(start, end, type)) {
            println("Preserved conflicting code/data at switch " + call);
            return false;
        }
        instruction.setFallThrough(null);
        for (final KeilSwitchTable.Case entry : table.cases()) {
            addTarget(call, code.getAddress(entry.target()), Integer.toHexString(entry.selector()));
        }
        addTarget(call, code.getAddress(table.defaultTarget()), "default");
        setPlateComment(start, "Keil C51 inline switch: " + table.cases().size() + " cases");
        return true;
    }

    private void addTarget(final Address call, final Address destination, final String selector)
            throws Exception {
        disassemble(destination);
        createLabel(destination, "switch_" + Long.toHexString(call.getOffset()) + "_" + selector,
                false, SourceType.ANALYSIS);
        currentProgram.getReferenceManager().addMemoryReference(call, destination,
                RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0);
    }

    private boolean defineInline(final Address start, final Address end,
            final DataType type) throws Exception {
        final var listing = currentProgram.getListing();
        final Data existing = listing.getDataAt(start);
        if (existing != null && existing.getMaxAddress().equals(end)
                && existing.getDataType().isEquivalent(type)) {
            return true;
        }
        final CodeUnit last = listing.getCodeUnitContaining(end);
        // An instruction decoded from table bytes can extend into the next real instruction.
        // Clear its full span only when the extra bytes have no independent references or annotations.
        final Address clearEnd = last instanceof Instruction && last.getMinAddress().compareTo(start) >= 0
                ? last.getMaxAddress() : end;
        if (!safeInlineRange(start, clearEnd)) {
            return false;
        }
        listing.clearCodeUnits(start, clearEnd, false);
        listing.createData(start, type);
        return true;
    }

    private boolean safeInlineRange(final Address start, final Address end) {
        final var listing = currentProgram.getListing();
        for (Address address = start; address.compareTo(end) <= 0; address = address.add(1)) {
            final Function function = getFunctionAt(address);
            if (function != null || hasProtectedSymbol(address)) {
                return false;
            }
            final CodeUnit unit = listing.getCodeUnitContaining(address);
            if (unit != null && (unit.getMinAddress().compareTo(start) < 0
                    || unit.getMaxAddress().compareTo(end) > 0
                    || unit instanceof Data data && data.isDefined())) {
                return false;
            }
            for (final var reference : getReferencesTo(address)) {
                final Address from = reference.getFromAddress();
                if (from.compareTo(start) < 0 || from.compareTo(end) > 0) {
                    return false;
                }
            }
        }
        return true;
    }

    private boolean hasProtectedSymbol(final Address address) {
        for (final var symbol : currentProgram.getSymbolTable().getSymbols(address)) {
            if (symbol.getSource() == SourceType.USER_DEFINED || symbol.getSource() == SourceType.IMPORTED) {
                return true;
            }
        }
        return false;
    }
}
