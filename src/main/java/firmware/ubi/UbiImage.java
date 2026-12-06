package firmware.ubi;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.Set;
import java.util.TreeMap;
import java.util.zip.CRC32;

import ghidra.app.util.bin.ByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** UBI volume reconstruction from complete, ECC-free, unambiguous UBI images. */
final class UbiImage {
	private static final int EC = 0x55424923;
	private static final int VID = 0x55424921;
	private static final int HEADER = 64;
	private static final int ENTRY = 172;
	private static final int LAYOUT = 0x7fffefff;
	private static final int MAX_VOLUMES = 128;

	record Extent(long offset, long length) {}
	record Volume(String name, long length, List<Extent> extents) {}
	private record Block(long data, int type, long size, long used, long padding, long crc) {}
	private record Geometry(long vid, long data, long sequence) {}

	private UbiImage() {}

	static boolean probe(ByteProvider p) throws IOException {
		return p.length() >= HEADER && validHeader(p.readBytes(0, HEADER), EC);
	}

	private static boolean validHeader(byte[] b, int magic) {
		return u32(b, 0) == magic && b[4] == 1 && crc(b, HEADER - 4) == u32(b, HEADER - 4);
	}

	private static Geometry geometry(byte[] b) throws IOException {
		long vid = u32(b, 16);
		long data = u32(b, 20);
		if (vid < HEADER || data < vid + HEADER) {
			throw new IOException("Invalid UBI header offsets");
		}
		return new Geometry(vid, data, u32(b, 24));
	}

	private static long pebSize(ByteProvider p, Geometry g, TaskMonitor monitor)
			throws IOException, CancelledException {
		// Find the next CRC-valid EC header at a candidate exact image divisor.
		// Generated UBI images start with allocated layout blocks.
		List<Long> candidates = new ArrayList<>();
		for (long factor = 1; factor <= p.length() / factor; factor++) {
			if (p.length() % factor == 0) {
				candidates.add(factor);
				candidates.add(p.length() / factor);
			}
		}
		candidates.sort(Long::compareTo);
		for (long size : candidates) {
			monitor.checkCancelled();
			if (size < g.data() + ENTRY || size > p.length() - HEADER) {
				continue;
			}
			byte[] next = p.readBytes(size, HEADER);
			if (validHeader(next, EC) && geometry(next).equals(g)) {
				return size;
			}
		}
		throw new IOException("Cannot determine UBI physical eraseblock size");
	}

	static List<Volume> volumes(ByteProvider p, TaskMonitor monitor) throws IOException, CancelledException {
		if (!probe(p)) {
			throw new IOException("Invalid UBI erase counter header");
		}
		Geometry g = geometry(p.readBytes(0, HEADER));
		long peb = pebSize(p, g, monitor);
		long leb = peb - g.data();
		int tableSize = (int) Math.min(MAX_VOLUMES, leb / ENTRY) * ENTRY;
		Map<Long, SortedMap<Long, Block>> blocks = new HashMap<>();
		Map<Long, byte[]> layouts = new HashMap<>();
		monitor.initialize(p.length(), "Reading UBI eraseblocks");
		for (long off = 0; off < p.length(); off += peb) {
			monitor.checkCancelled();
			monitor.setProgress(off);
			byte[] ec = p.readBytes(off, HEADER);
			if (!validHeader(ec, EC) || !geometry(ec).equals(g)) {
				throw new IOException("Invalid or inconsistent UBI eraseblock at " + off);
			}
			byte[] v = p.readBytes(off + g.vid(), HEADER);
			if (erased(v)) {
				continue;
			}
			if (!validHeader(v, VID) || v[6] != 0) {
				throw new IOException("Invalid or interrupted UBI volume header at " + off);
			}
			long id = u32(v, 8);
			long lnum = u32(v, 12);
			long data = off + g.data();
			if (id == LAYOUT) {
				if (lnum > 1 || layouts.putIfAbsent(lnum, p.readBytes(data, tableSize)) != null) {
					throw new IOException("Ambiguous UBI layout blocks");
				}
			} else if (id < MAX_VOLUMES) {
				Block block = new Block(data, v[5], u32(v, 20), u32(v, 24), u32(v, 28), u32(v, 32));
				if (blocks.computeIfAbsent(id, k -> new TreeMap<>()).putIfAbsent(lnum, block) != null) {
					throw new IOException("Duplicate logical eraseblock in volume " + id);
				}
			} else {
				throw new IOException("Unsupported internal UBI volume " + id);
			}
		}
		byte[] table = layouts.get(0L);
		if (table == null || !Arrays.equals(table, layouts.get(1L))) {
			throw new IOException("Missing or disagreeing UBI volume tables");
		}
		List<Volume> result = new ArrayList<>();
		Set<String> names = new HashSet<>();
		for (int i = 0; i < table.length / ENTRY; i++) {
			monitor.checkCancelled();
			byte[] entry = Arrays.copyOfRange(table, i * ENTRY, (i + 1) * ENTRY);
			if (crc(entry, ENTRY - 4) != u32(entry, ENTRY - 4)) {
				throw new IOException("Invalid UBI volume table CRC");
			}
			long reserved = u32(entry, 0);
			if (reserved == 0) {
				continue;
			}
			int type = entry[12];
			int nameLength = Short.toUnsignedInt(ByteBuffer.wrap(entry, 14, 2).getShort());
			long padding = u32(entry, 8);
			if (nameLength < 1 || nameLength > 127 || padding >= leb || entry[13] != 0
					|| (type != 1 && type != 2)) {
				throw new IOException("Invalid or updating UBI volume table entry");
			}
			String name = new String(entry, 16, nameLength, StandardCharsets.UTF_8);
			if (name.contains("/") || name.contains("\\") || name.contains("\0") || ".".equals(name)
					|| "..".equals(name) || !names.add(name)) {
				throw new IOException("Invalid or duplicate UBI volume name");
			}
			SortedMap<Long, Block> mapped = blocks.remove((long) i);
			if (mapped == null) {
				result.add(new Volume(name, 0, List.of()));
				continue;
			}
			if (mapped.size() > reserved) {
				throw new IOException("UBI volume exceeds reservation");
			}
			long length = 0;
			long logical = 0;
			long capacity = leb - padding;
			List<Extent> extents = new ArrayList<>();
			for (var item : mapped.entrySet()) {
				monitor.checkCancelled();
				Block block = item.getValue();
				if (item.getKey() != logical || block.type() != type || block.padding() != padding) {
					throw new IOException("Sparse or inconsistent UBI volume " + name);
				}
				logical++;
				long size = capacity;
				if (type == 2) {
					size = block.size();
					if (block.used() != mapped.size() || size == 0 || size > capacity
							|| (logical < mapped.size() && size != capacity)
							|| crc(p.readBytes(block.data(), size), size) != block.crc()) {
						throw new IOException("Invalid static UBI block in " + name);
					}
				}
				length += size;
				extents.add(new Extent(block.data(), size));
			}
			result.add(new Volume(name, length, List.copyOf(extents)));
		}
		if (!blocks.isEmpty() || result.isEmpty()) {
			throw new IOException("Unlisted or missing UBI volumes");
		}
		return List.copyOf(result);
	}

	private static boolean erased(byte[] b) {
		for (byte value : b) {
			if (value != (byte) 0xff) {
				return false;
			}
		}
		return true;
	}

	private static long crc(byte[] b, long length) {
		CRC32 crc = new CRC32();
		crc.update(b, 0, Math.toIntExact(length));
		return crc.getValue() ^ 0xffffffffL;
	}

	private static long u32(byte[] b, int offset) {
		return Integer.toUnsignedLong(ByteBuffer.wrap(b, offset, 4).getInt());
	}
}
