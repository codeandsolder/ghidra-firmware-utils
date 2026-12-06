// Validate and extract ASM2464 bank images, each mapped at CPU address zero.
// @category Firmware.MCS51

import firmware.mcs51.AsmediaImage;
import ghidra.app.script.GhidraScript;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** Export independently importable bank views without altering the input file. */
public class SplitAsmediaFirmware extends GhidraScript {
    @Override
    public void run() throws Exception {
        final Path input = askFile("ASM2464 firmware update image", "Open").toPath();
        final Path output = askDirectory("Output directory", "Select").toPath();
        if (Files.size(input) != AsmediaImage.IMAGE_SIZE) {
            throw new IllegalArgumentException("Invalid ASM2464 update image length");
        }
        final byte[] image = Files.readAllBytes(input);
        AsmediaImage.validate(image);
        final String base = input.getFileName().toString();
        final Path bank0 = output.resolve(base + ".bank0.bin");
        final Path bank1 = output.resolve(base + ".bank1.bin");
        if (Files.exists(bank0) || Files.exists(bank1)) {
            throw new IllegalArgumentException("Bank output already exists");
        }
        Files.write(bank0, AsmediaImage.bank(image, 0), StandardOpenOption.CREATE_NEW);
        Files.write(bank1, AsmediaImage.bank(image, 1), StandardOpenOption.CREATE_NEW);
        println("Validated ASM2464 firmware, wrote " + bank0 + " and " + bank1);
    }
}
