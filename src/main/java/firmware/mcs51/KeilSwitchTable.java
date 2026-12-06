package firmware.mcs51;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Parser for Keil C51's inline unsigned-byte switch dispatch tables. */
public final class KeilSwitchTable {
    private static final byte[] SIGNATURE = {
        (byte) 0xd0, (byte) 0x83, (byte) 0xd0, (byte) 0x82,
        (byte) 0xf8, (byte) 0xe4, (byte) 0x93, 0x70, 0x12, 0x74, 0x01,
        (byte) 0x93, 0x70, 0x0d, (byte) 0xa3, (byte) 0xa3, (byte) 0x93
    };

    /** A selector value and its absolute CODE-space destination. */
    public record Case(int selector, int target) {
    }

    /** Extent is exclusive; the default destination follows the zero sentinel. */
    public record Table(int call, int end, List<Case> cases, int defaultTarget) {
        public Table {
            cases = List.copyOf(cases);
        }
    }

    private KeilSwitchTable() {
    }

    /** Find all matching helpers, so ambiguous inputs can be rejected by callers. */
    public static List<Integer> helpers(final byte[] image) {
        return Mcs51Code.find(image, SIGNATURE);
    }

    /** Enumerate bounded candidate tables for a previously identified helper. */
    public static List<Table> tables(final byte[] image, final int helper) {
        final List<Table> result = new ArrayList<>();
        for (int offset = 0; offset < image.length; offset++) {
            parse(image, offset, helper).ifPresent(result::add);
        }
        return List.copyOf(result);
    }

    /** Parse an LCALL to a known helper and validate the entire inline table. */
    public static Optional<Table> parse(final byte[] image, final int call, final int helper) {
        if (call < 0 || call > image.length - 7 || image[call] != 0x12
                || Mcs51Code.word(image, call + 1) != helper) {
            return Optional.empty();
        }
        final List<Case> entries = new ArrayList<>();
        final Set<Integer> selectors = new HashSet<>();
        int pos = call + 3;
        while (pos <= image.length - 4) {
            final int target = Mcs51Code.word(image, pos);
            if (target == 0) {
                final int end = pos + 4;
                final int fallback = Mcs51Code.word(image, pos + 2);
                return finish(image.length, call, end, entries, fallback);
            }
            final int selector = Byte.toUnsignedInt(image[pos + 2]);
            if (target >= image.length || !selectors.add(selector)) {
                return Optional.empty();
            }
            entries.add(new Case(selector, target));
            pos += 3;
        }
        return Optional.empty();
    }

    private static Optional<Table> finish(final int length, final int call,
            final int end, final List<Case> entries, final int fallback) {
        if (entries.isEmpty() || !validTarget(fallback, length, call, end)
                || entries.stream().anyMatch(entry -> !validTarget(entry.target(), length, call, end))) {
            return Optional.empty();
        }
        return Optional.of(new Table(call, end, entries, fallback));
    }

    private static boolean validTarget(final int target, final int length,
            final int call, final int end) {
        return target < length && (target < call + 3 || target >= end);
    }

}
