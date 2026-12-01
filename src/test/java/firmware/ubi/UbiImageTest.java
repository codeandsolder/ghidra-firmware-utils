package firmware.ubi;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.zip.CRC32;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.util.task.TaskMonitor;
import org.junit.jupiter.api.Test;

class UbiImageTest {
	private static final int PEB = 32768;
	private static final int VID = 512;
	private static final int DATA = 1024;
	private static final int ENTRY = 172;

	private static void crc(byte[] image, int start, int count) {
		CRC32 crc = new CRC32();
		crc.update(image, start, count);
		ByteBuffer.wrap(image).putInt(start + count, (int) (crc.getValue() ^ 0xffffffffL));
	}

	private static byte[] image() {
		byte[] image = new byte[4 * PEB];
		ByteBuffer buffer = ByteBuffer.wrap(image);
		for (int i = 0; i < 4; i++) {
			int offset = i * PEB;
			buffer.putInt(offset, 0x55424923);
			image[offset + 4] = 1;
			buffer.putInt(offset + 16, VID);
			buffer.putInt(offset + 20, DATA);
			buffer.putInt(offset + 24, 123);
			crc(image, offset, 60);
			int header = offset + VID;
			buffer.putInt(header, 0x55424921);
			image[header + 4] = 1;
			image[header + 5] = (byte) (i < 2 ? 1 : 2);
			buffer.putInt(header + 8, i < 2 ? 0x7fffefff : 0);
			buffer.putInt(header + 12, i % 2);
			if (i < 2) {
				int table = offset + DATA;
				buffer.putInt(table, 2);
				buffer.putInt(table + 4, 1);
				image[table + 12] = 2;
				buffer.putShort(table + 14, (short) 6);
				buffer.position(table + 16);
				buffer.put("kernel".getBytes(StandardCharsets.US_ASCII));
				for (int e = 0; e < 128; e++) {
					crc(image, table + e * ENTRY, ENTRY - 4);
				}
			} else {
				int size = i == 2 ? PEB - DATA : 7;
				Arrays.fill(image, offset + DATA, offset + DATA + size, (byte) i);
				buffer.putInt(header + 20, size);
				buffer.putInt(header + 24, 2);
				CRC32 dataCrc = new CRC32();
				dataCrc.update(image, offset + DATA, size);
				buffer.putInt(header + 32, (int) (dataCrc.getValue() ^ 0xffffffffL));
			}
			crc(image, header, 60);
		}
		return image;
	}

	@Test
	void reconstructsStaticVolumeInLogicalOrder() throws Exception {
		byte[] image = image();
		assertEquals(List.of(new UbiImage.Volume("kernel", PEB - DATA + 7,
			List.of(new UbiImage.Extent(2L * PEB + DATA, PEB - DATA),
				new UbiImage.Extent(3L * PEB + DATA, 7)))),
			UbiImage.volumes(new ByteArrayProvider(image), TaskMonitor.DUMMY));
	}

	@Test
	void rejectsCorruptedStaticDataAndConflictingTables() {
		byte[] bad = image();
		bad[3 * PEB + DATA] ^= 1;
		assertThrows(IOException.class, () -> UbiImage.volumes(new ByteArrayProvider(bad), TaskMonitor.DUMMY));
		byte[] conflict = image();
		conflict[PEB + DATA + 16] ^= 1;
		crc(conflict, PEB + DATA, ENTRY - 4);
		assertThrows(IOException.class, () -> UbiImage.volumes(new ByteArrayProvider(conflict), TaskMonitor.DUMMY));
	}
}
