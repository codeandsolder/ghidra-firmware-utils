package firmware.mcs51;

import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;

/** Byte-level helpers for raw MCS-51 CODE images. */
public final class Mcs51Code {
    private Mcs51Code() {
    }

    /** Decode an absolute/short unconditional jump without treating other vector bytes as code. */
    public static OptionalInt jumpTarget(final byte[] image, final int address) {
        if (address < 0 || address >= image.length - 1) {
            return OptionalInt.empty();
        }
        final int opcode = Byte.toUnsignedInt(image[address]);
        final int target;
        if (opcode == 0x02 && address < image.length - 2) {
            target = word(image, address + 1);
        } else if ((opcode & 0x1f) == 0x01) {
            target = ((address + 2) & 0xf800) | ((opcode & 0xe0) << 3)
                    | Byte.toUnsignedInt(image[address + 1]);
        } else if (opcode == 0x80) {
            target = (address + 2 + image[address + 1]) & 0xffff;
        } else {
            return OptionalInt.empty();
        }
        return target < image.length && target != address ? OptionalInt.of(target) : OptionalInt.empty();
    }

    /** Track a known 16-bit DPTR through a single decoded base-8051 instruction.
     * Unknown direct writes to DPTR or its bank selector terminate the trace.
     */
    public static OptionalInt pointerAfter(final int pointer, final byte[] instruction) {
        final int opcode = Byte.toUnsignedInt(instruction[0]);
        if (opcode == 0xa3) {
            return OptionalInt.of((pointer + 1) & 0xffff);
        }
        if (opcode == 0x90 && instruction.length == 3) {
            return OptionalInt.of(word(instruction, 1));
        }
        final int destination = directDestination(opcode, instruction);
        if (destination == 0x93 || destination == 0x86) {
            return OptionalInt.empty();
        }
        if (destination != 0x82 && destination != 0x83) {
            return OptionalInt.of(pointer);
        }
        final int shift = destination == 0x82 ? 0 : 8;
        final int oldValue = (pointer >>> shift) & 0xff;
        final OptionalInt value = directValue(opcode, instruction, oldValue, pointer);
        if (value.isEmpty()) {
            return OptionalInt.empty();
        }
        return OptionalInt.of((pointer & ~(0xff << shift)) | ((value.getAsInt() & 0xff) << shift));
    }

    private static int directDestination(final int opcode, final byte[] instruction) {
        if (opcode == 0x85 && instruction.length == 3) {
            return Byte.toUnsignedInt(instruction[2]);
        }
        if (instruction.length >= 2 && (opcode == 0x05 || opcode == 0x15
                || opcode == 0x42 || opcode == 0x43 || opcode == 0x52 || opcode == 0x53
                || opcode == 0x62 || opcode == 0x63 || opcode == 0x75
                || opcode >= 0x86 && opcode <= 0x8f || opcode == 0xc5 || opcode == 0xd0
                || opcode == 0xd5 || opcode == 0xf5)) {
            return Byte.toUnsignedInt(instruction[1]);
        }
        return -1;
    }

    private static OptionalInt directValue(final int opcode, final byte[] instruction,
            final int oldValue, final int pointer) {
        if (opcode == 0x05) {
            return OptionalInt.of(oldValue + 1);
        }
        if (opcode == 0x15 || opcode == 0xd5) {
            return OptionalInt.of(oldValue - 1);
        }
        if (instruction.length != 3) {
            return OptionalInt.empty();
        }
        final int immediate = Byte.toUnsignedInt(instruction[2]);
        return switch (opcode) {
            case 0x43 -> OptionalInt.of(oldValue | immediate);
            case 0x53 -> OptionalInt.of(oldValue & immediate);
            case 0x63 -> OptionalInt.of(oldValue ^ immediate);
            case 0x75 -> OptionalInt.of(immediate);
            case 0x85 -> switch (Byte.toUnsignedInt(instruction[1])) {
                case 0x82 -> OptionalInt.of(pointer & 0xff);
                case 0x83 -> OptionalInt.of(pointer >>> 8);
                default -> OptionalInt.empty();
            };
            default -> OptionalInt.empty();
        };
    }

    static int word(final byte[] image, final int offset) {
        return Byte.toUnsignedInt(image[offset]) * 256 + Byte.toUnsignedInt(image[offset + 1]);
    }

    static boolean matches(final byte[] image, final int offset, final byte[] pattern) {
        if (offset < 0 || offset > image.length - pattern.length) {
            return false;
        }
        for (int index = 0; index < pattern.length; index++) {
            if (image[offset + index] != pattern[index]) {
                return false;
            }
        }
        return true;
    }

    static List<Integer> find(final byte[] image, final byte[] pattern) {
        final List<Integer> result = new ArrayList<>();
        for (int offset = 0; offset <= image.length - pattern.length; offset++) {
            if (matches(image, offset, pattern)) {
                result.add(offset);
            }
        }
        return List.copyOf(result);
    }
}
