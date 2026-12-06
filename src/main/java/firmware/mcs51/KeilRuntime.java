package firmware.mcs51;

import java.util.ArrayList;
import java.util.List;

/** Identifies C51 runtime helpers by instruction structure rather than fixed addresses. */
public final class KeilRuntime {
    private static final byte[] STORE_DWORD = {
        (byte) 0xec, (byte) 0xf0, (byte) 0xa3, (byte) 0xed, (byte) 0xf0,
        (byte) 0xa3, (byte) 0xee, (byte) 0xf0, (byte) 0xa3, (byte) 0xef, (byte) 0xf0, 0x22
    };
    private static final byte[] INLINE_PREFIX = {
        (byte) 0xa8, (byte) 0x82, (byte) 0x85, (byte) 0x83, (byte) 0xf0,
        (byte) 0xd0, (byte) 0x83, (byte) 0xd0, (byte) 0x82
    };
    private static final byte[] INLINE_BYTE = {
        (byte) 0xe4, (byte) 0x93, (byte) 0xa3, (byte) 0xc5, (byte) 0x83,
        (byte) 0xc5, (byte) 0xf0, (byte) 0xc5, (byte) 0x83, (byte) 0xc8,
        (byte) 0xc5, (byte) 0x82, (byte) 0xc8, (byte) 0xf0, (byte) 0xa3,
        (byte) 0xc5, (byte) 0x83, (byte) 0xc5, (byte) 0xf0, (byte) 0xc5,
        (byte) 0x83, (byte) 0xc8, (byte) 0xc5, (byte) 0x82, (byte) 0xc8, 0x22
    };

    private KeilRuntime() {
    }

    /** Return all candidates for the register-to-XDATA four-byte store helper. */
    public static List<Integer> stores(final byte[] image) {
        return Mcs51Code.find(image, STORE_DWORD);
    }

    /** Detect four calls to the same verified inline-byte copy routine. */
    public static List<Integer> inlineCopies(final byte[] image) {
        final List<Integer> result = new ArrayList<>();
        for (int pos = 0; pos <= image.length - 23; pos++) {
            if (Mcs51Code.matches(image, pos, INLINE_PREFIX) && validInlineCopy(image, pos)) {
                result.add(pos);
            }
        }
        return List.copyOf(result);
    }

    private static boolean validInlineCopy(final byte[] image, final int pos) {
        final int firstCall = pos + INLINE_PREFIX.length;
        final int target = Mcs51Code.word(image, firstCall + 1);
        for (int offset = 0; offset < 12; offset += 3) {
            final int call = firstCall + offset;
            if (image[call] != 0x12 || Mcs51Code.word(image, call + 1) != target) {
                return false;
            }
        }
        return image[firstCall + 12] == (byte) 0xe4
                && image[firstCall + 13] == 0x73 && Mcs51Code.matches(image, target, INLINE_BYTE);
    }

}
