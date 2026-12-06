// Repair false non-returning flags on proven straight-line MCS-51 returning runtime helpers.
// @category Firmware.MCS51

import firmware.mcs51.KeilRuntime;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import java.util.TreeSet;
import java.util.List;
import java.util.Set;

/** Repair analysis-created terminal calls while leaving genuine tail jumps intact. */
public class Mcs51RepairRuntimeReturns extends GhidraScript {
    @Override
    public void run() throws Exception {
        final var code = currentProgram.getAddressFactory().getAddressSpace("CODE");
        if (code == null || !currentProgram.getLanguageID().toString().startsWith("8051:")) {
            throw new IllegalArgumentException("Expected an MCS-51 program");
        }
        final var block = currentProgram.getMemory().getBlock(code.getAddress(0));
        if (block == null || !block.isInitialized() || block.getSize() > 0x10000) {
            throw new IllegalArgumentException("Expected a mapped 64 KiB or smaller CODE image at zero");
        }
        final byte[] image = new byte[(int) block.getSize()];
        currentProgram.getMemory().getBytes(code.getAddress(0), image);
        final String option = "Non-Returning Functions - Discovered";
        final var options = getCurrentAnalysisOptionsAndValues(currentProgram);
        if (!options.containsKey(option)) {
            throw new IllegalStateException("Cannot verify non-return discovery option in this Ghidra version");
        }
        if ("true".equalsIgnoreCase(options.get(option))) {
            if (!List.of(getScriptArgs()).contains("--disable-discovery")) {
                throw new IllegalArgumentException("Disable non-return discovery for this program or pass --disable-discovery");
            }
            setAnalysisOption(currentProgram, option, "false");
            println("Disabled non-return discovery for this program");
        }
        final Set<Address> callers = new TreeSet<>();
        int repaired = 0;
        for (final KeilRuntime.ReturningHelper transfer : KeilRuntime.returningHelpers(image)) {
            monitor.checkCancelled();
            final Address entry = code.getAddress(transfer.address());
            final Function function = getFunctionAt(entry);
            if (function != null && function.hasNoReturn()
                    && (function.getSignatureSource() == SourceType.DEFAULT
                        || function.getSignatureSource() == SourceType.ANALYSIS)
                    && function.getBody().getNumAddresses() == transfer.length()
                    && function.getBody().contains(entry, entry.add(transfer.length() - 1))) {
                repair(function, callers);
                repaired++;
            }
        }
        analyzeChanges(currentProgram);
        for (final Address address : callers) {
            final Function function = getFunctionAt(address);
            if (function != null) {
                CreateFunctionCmd.fixupFunctionBody(currentProgram, function, monitor);
            }
        }
        analyzeChanges(currentProgram);
        println("Repaired " + repaired + " returning runtime helpers; revisited " + callers.size() + " caller bodies");
    }

    private void repair(final Function function, final Set<Address> callers) throws Exception {
        function.setNoReturn(false);
        println("Restored RET semantics at " + function.getEntryPoint());
        for (final var reference : getReferencesTo(function.getEntryPoint())) {
            monitor.checkCancelled();
            final var instruction = getInstructionAt(reference.getFromAddress());
            if (instruction == null || instruction.getFlowOverride() != FlowOverride.CALL_RETURN) {
                continue;
            }
            final int opcode = Byte.toUnsignedInt(instruction.getBytes()[0]);
            if (opcode != 0x12 && (opcode & 0x1f) != 0x11) {
                continue;
            }
            final Function owner = getFunctionContaining(instruction.getAddress());
            if (owner != null) {
                callers.add(owner.getEntryPoint());
            }
            instruction.setFlowOverride(FlowOverride.NONE);
            final Address next = instruction.getAddress().add(instruction.getLength());
            if (currentProgram.getListing().isUndefined(next, next)) {
                disassemble(next);
            }
        }
    }
}
