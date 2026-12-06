package firmware.mcs51;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Resolves the ASM2464 shared-ROM far-call veneer table without conflating the two code banks. */
public final class AsmediaBankCalls {
    private static final int SHARED_SIZE = 0x8000;
    private static final int DISPATCH_SIZE = 17;
    private static final int VENEER_SIZE = 5;
    private static final byte[] PREFIX = HexFormat.of().parseHex("c0087400c0e0c082c0837508");

    /** A common-code veneer that dispatches to an explicitly selected upper bank. */
    public record Veneer(int address, int dispatcher, int bank, int target) {
    }

    private AsmediaBankCalls() {
    }

    /** Parse the contiguous table following the two verified stack-based trampolines. */
    public static List<Veneer> discover(final byte[] image) {
        if (image.length <= SHARED_SIZE || image.length > 0x10000) {
            return List.of();
        }
        List<Veneer> result = List.of();
        for (int offset = 0; offset <= SHARED_SIZE - 2 * DISPATCH_SIZE; offset++) {
            if (dispatcher(image, offset, 0) && dispatcher(image, offset + DISPATCH_SIZE, 1)) {
                final List<Veneer> table = table(image, offset);
                if (!table.isEmpty()) {
                    if (!result.isEmpty()) {
                        throw new IllegalArgumentException("Ambiguous ASMedia veneer table");
                    }
                    result = table;
                }
            }
        }
        return result;
    }

    private static boolean dispatcher(final byte[] image, final int offset, final int bank) {
        final int restore = offset + 10;
        if ((offset >>> 8) != (restore >>> 8)) {
            return false;
        }
        final byte[] pattern = PREFIX.clone();
        pattern[3] = (byte) (offset >>> 8);
        return Mcs51Code.matches(image, offset, pattern)
                && Byte.toUnsignedInt(image[offset + 12]) == (restore & 0xff)
                && image[offset + 13] == 0x75 && image[offset + 14] == (byte) 0x96
                && image[offset + 15] == bank && image[offset + 16] == 0x22;
    }

    private static List<Veneer> table(final byte[] image, final int dispatcher) {
        final List<Veneer> result = new ArrayList<>();
        for (int offset = dispatcher + 2 * DISPATCH_SIZE;
                offset <= SHARED_SIZE - VENEER_SIZE; offset += VENEER_SIZE) {
            if (image[offset] != (byte) 0x90 || (image[offset + 3] & 0x1f) != 0x01) {
                break;
            }
            final int jump = Mcs51Code.jumpTarget(image, offset + 3).orElse(-1);
            final int bank;
            if (jump == dispatcher) {
                bank = 0;
            } else if (jump == dispatcher + DISPATCH_SIZE) {
                bank = 1;
            } else {
                break;
            }
            final int target = Mcs51Code.word(image, offset + 1);
            if (target < SHARED_SIZE || target >= image.length) {
                throw new IllegalArgumentException("Invalid target in ASMedia veneer table");
            }
            result.add(new Veneer(offset, jump, bank, target));
        }
        return List.copyOf(result);
    }
}
