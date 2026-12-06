package firmware.mcs51;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Identifies C51 runtime helpers by instruction structure rather than fixed addresses. */
public final class KeilRuntime {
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

    /** One contiguous register/XDATA transfer; -1 advance means DPTR is no longer known. */
    public record Transfer(int address, int width, boolean read, int advance, boolean inlineLiteral) {
    }

    /** Find simple MOVX register-transfer routines, including callable suffixes. */
    public static List<Transfer> transfers(final byte[] image) {
        final List<Transfer> result = new ArrayList<>();
        for (int pos = 0; pos <= image.length - 3; pos++) {
            transferAt(image, pos).ifPresent(result::add);
        }
        for (final int pos : inlineCopies(image)) {
            result.add(new Transfer(pos, 4, false, -1, true));
        }
        return List.copyOf(result);
    }

    private static Optional<Transfer> transferAt(final byte[] image, final int start) {
        final boolean read = Byte.toUnsignedInt(image[start]) == 0xe0;
        int pos = start;
        int registers = 0;
        int width = 0;
        int advance = 0;
        while (pos <= image.length - 3) {
            final int register = transferRegister(image, pos, read);
            if (register < 0 || (registers & (1 << register)) != 0) {
                return Optional.empty();
            }
            registers |= 1 << register;
            width++;
            pos += 2;
            if (image[pos] == 0x22) {
                return Optional.of(new Transfer(start, width, read, advance, false));
            }
            if (image[pos] != (byte) 0xa3) {
                return Optional.empty();
            }
            pos++;
            if (pos >= image.length) {
                return Optional.empty();
            }
            advance++;
            if (image[pos] == 0x22) {
                return Optional.of(new Transfer(start, width, read, advance, false));
            }
        }
        return Optional.empty();
    }

    private static int transferRegister(final byte[] image, final int offset, final boolean read) {
        final int first = Byte.toUnsignedInt(image[offset]);
        final int second = Byte.toUnsignedInt(image[offset + 1]);
        if (read && first == 0xe0 && second >= 0xf8) {
            return second - 0xf8;
        }
        if (!read && first >= 0xe8 && first <= 0xef && second == 0xf0) {
            return first - 0xe8;
        }
        return -1;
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
