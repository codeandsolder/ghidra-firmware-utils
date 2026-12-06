package firmware.mcs51;

import java.util.Arrays;
import java.util.zip.CRC32;

/** Validates and maps the two-bank ASM2464 firmware update container. */
public final class AsmediaImage {
    private static final int SHARED_SIZE = 0x8000;
    private static final int HEADER_SIZE = 4;
    private static final int TRAILER_SIZE = 6;
    private static final int BANK_SIZE = 0x7f6b;
    private static final int PAYLOAD_SIZE = SHARED_SIZE + 2 * BANK_SIZE;

    public static final int IMAGE_SIZE = HEADER_SIZE + PAYLOAD_SIZE + TRAILER_SIZE;

    private AsmediaImage() {
    }

    /** Return a CPU-addressed image of the shared code and selected upper bank. */
    public static byte[] bank(final byte[] image, final int bank) {
        if (bank != 0 && bank != 1) {
            throw new IllegalArgumentException("Expected bank 0 or 1");
        }
        validate(image);
        final byte[] result = Arrays.copyOfRange(image, HEADER_SIZE,
                HEADER_SIZE + SHARED_SIZE + BANK_SIZE);
        if (bank == 1) {
            System.arraycopy(image, HEADER_SIZE + SHARED_SIZE + BANK_SIZE,
                    result, SHARED_SIZE, BANK_SIZE);
        }
        return result;
    }

    /** Validate length, trailer marker, additive checksum and CRC32. */
    public static void validate(final byte[] image) {
        final int end = HEADER_SIZE + PAYLOAD_SIZE;
        if (image.length != IMAGE_SIZE || littleEndian32(image, 0) != PAYLOAD_SIZE
                || Byte.toUnsignedInt(image[end]) != 0xa5) {
            throw new IllegalArgumentException("Invalid ASM2464 container geometry");
        }
        int sum = 0;
        for (int i = HEADER_SIZE; i < end; i++) {
            sum += Byte.toUnsignedInt(image[i]);
        }
        final CRC32 crc = new CRC32();
        crc.update(image, HEADER_SIZE, PAYLOAD_SIZE);
        if ((sum & 0xff) != Byte.toUnsignedInt(image[end + 1])
                || crc.getValue() != littleEndian32(image, end + 2)) {
            throw new IllegalArgumentException("ASM2464 container checksum mismatch");
        }
    }

    private static long littleEndian32(final byte[] bytes, final int offset) {
        long value = 0;
        for (int i = 0; i < Integer.BYTES; i++) {
            value |= (long) Byte.toUnsignedInt(bytes[offset + i]) << (8 * i);
        }
        return value;
    }
}
