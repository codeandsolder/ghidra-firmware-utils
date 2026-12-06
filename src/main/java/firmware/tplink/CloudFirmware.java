package firmware.tplink;

import java.io.IOException;
import java.io.OutputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.SignatureException;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import ghidra.app.util.bin.ByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Read-only TP-Link Cloud SafeLoader decoding, using the public verification key. */
final class CloudFirmware {
	static final int PREFIX = 20;
	static final int SIGNATURE = 0x130;
	static final int ENCRYPTED = 0x230;
	static final int PAYLOAD = 0x1014;
	private static final int CHUNK = 1 << 20;
	private static final int RECORD = 44;
	private static final byte[] CLOUD = "fw-type:Cloud".getBytes(StandardCharsets.US_ASCII);
	private static final byte[] MARKER = HexFormat.of().parseHex("aa554c5e831f534ba1f8f7c918df8fbf7da155aa");
	private static final byte[] CLEAR = HexFormat.of().parseHex("aa559dd1a8c88331c969fbbfbcf0d43270c755aa");
	private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9_.-]{0,31}");
	private static final Pattern TABLE = Pattern.compile("fwup-ptn ([A-Za-z0-9][A-Za-z0-9_.-]{0,31}) base 0x([0-9a-fA-F]{1,8}) size 0x([0-9a-fA-F]{1,8})\\s*");

	record Region(String name, long offset, long length) {}

	private CloudFirmware() {}

	static boolean probe(ByteProvider p) throws IOException {
		return p.length() >= PAYLOAD + RECORD
			&& u32(p.readBytes(0, 4), 0) == p.length()
			&& Arrays.equals(p.readBytes(PREFIX, CLOUD.length), CLOUD)
			&& u32(p.readBytes(0x110, 4), 0) == 0x200
			&& Arrays.equals(p.readBytes(0x114, MARKER.length), MARKER);
	}

	static RSAPublicKey publicKey() throws IOException, GeneralSecurityException {
		try (InputStream stream = CloudFirmware.class.getResourceAsStream("router-public.der")) {
			if (stream == null) {
				throw new IOException("TP-Link public verification key missing");
			}
			return (RSAPublicKey) KeyFactory.getInstance("RSA")
				.generatePublic(new X509EncodedKeySpec(stream.readAllBytes()));
		}
	}

	/** Recover the RFC 8017 PSS salt; caller must verify the message before using it. */
	static byte[] recoverSalt(byte[] signature, RSAPublicKey key) throws GeneralSecurityException {
		int bits = key.getModulus().bitLength() - 1;
		int length = (bits + 7) / 8;
		BigInteger number = new BigInteger(1, signature);
		if (key.getModulus().bitLength() != 2048 || signature.length != 256
				|| number.compareTo(key.getModulus()) >= 0) {
			throw new SignatureException("Invalid RSA signature size or value");
		}
		byte[] raw = number.modPow(key.getPublicExponent(), key.getModulus()).toByteArray();
		byte[] em = new byte[length];
		int copy = Math.min(raw.length, length);
		System.arraycopy(raw, raw.length - copy, em, length - copy, copy);
		int dbLength = length - 33;
		int unused = 8 * length - bits;
		if (em[length - 1] != (byte) 0xbc || (em[0] & (0xff << (8 - unused))) != 0) {
			throw new SignatureException("Invalid PSS encoding");
		}
		byte[] hash = Arrays.copyOfRange(em, dbLength, length - 1);
		MessageDigest sha = MessageDigest.getInstance("SHA-256");
		for (int pos = 0; pos < dbLength; pos += 32) {
			sha.update(hash);
			byte[] mask = sha.digest(ByteBuffer.allocate(4).putInt(pos / 32).array());
			for (int j = 0; j < Math.min(32, dbLength - pos); j++) {
				em[pos + j] ^= mask[j];
			}
		}
		em[0] &= (byte) (0xff >>> unused);
		int pos = 0;
		while (pos < dbLength && em[pos] == 0) {
			pos++;
		}
		if (pos == dbLength || em[pos] != 1) {
			throw new SignatureException("Invalid PSS delimiter");
		}
		return Arrays.copyOfRange(em, pos + 1, dbLength);
	}

	static void decode(ByteProvider p, RSAPublicKey key, OutputStream out, TaskMonitor monitor)
			throws IOException, CancelledException {
		if (!probe(p)) {
			throw new IOException("Unsupported Cloud firmware header");
		}
		try {
			byte[] signature = p.readBytes(SIGNATURE, 256);
			reverse(signature);
			byte[] salt = recoverSalt(signature, key);
			Signature verifier = Signature.getInstance("RSASSA-PSS");
			verifier.setParameter(new PSSParameterSpec("SHA-256", "MGF1",
				MGF1ParameterSpec.SHA256, salt.length, 1));
			verifier.initVerify(key);
			verifier.update(p.readBytes(PREFIX, SIGNATURE - PREFIX));
			verifier.update(new byte[256]);
			for (long pos = ENCRYPTED; pos < p.length(); pos += CHUNK) {
				monitor.checkCancelled();
				byte[] chunk = p.readBytes(pos, Math.min(CHUNK, p.length() - pos));
				verifier.update(chunk);
			}
			if (!verifier.verify(signature)) {
				throw new SignatureException("TP-Link firmware signature verification failed");
			}

			// The signature covers ciphertext. Do not emit any decoded data before verification.
			boolean clear = Arrays.equals(p.readBytes(0x254, CLEAR.length), CLEAR);
			if (!clear && salt.length < 32) {
				throw new SignatureException("PSS salt cannot contain the AES key and IV");
			}
			Cipher cipher = null;
			if (!clear) {
				cipher = Cipher.getInstance("AES/CBC/NoPadding");
				cipher.init(Cipher.DECRYPT_MODE,
					new SecretKeySpec(salt, 0, 16, "AES"), new IvParameterSpec(salt, 16, 16));
			}
			out.write(p.readBytes(0, ENCRYPTED));
			long end = clear ? p.length() : ENCRYPTED + ((p.length() - ENCRYPTED) & ~15L);
			for (long pos = ENCRYPTED; pos < end; pos += CHUNK) {
				monitor.checkCancelled();
				byte[] chunk = p.readBytes(pos, Math.min(CHUNK, end - pos));
				out.write(clear ? chunk : cipher.update(chunk));
			}
			if (cipher != null) {
				out.write(cipher.doFinal());
			}
			out.write(p.readBytes(end, p.length() - end));
		} catch (GeneralSecurityException ex) {
			throw new IOException("Cannot authenticate/decode TP-Link Cloud firmware", ex);
		}
	}

	static List<Region> regions(ByteProvider p) throws IOException {
		if (p.length() < PAYLOAD + RECORD) {
			throw new IOException("Truncated Cloud payload");
		}
		if (Arrays.equals(p.readBytes(PAYLOAD, 9), "fwup-ptn ".getBytes(StandardCharsets.US_ASCII))) {
			return tableRegions(p);
		}
		List<Region> result = new ArrayList<>();
		Set<String> names = new HashSet<>();
		long pos = PAYLOAD;
		while (true) {
			if (pos > p.length() - RECORD) {
				throw new IOException("Truncated linked partition record");
			}
			byte[] record = p.readBytes(pos, RECORD);
			int end = 0;
			while (end < 32 && record[end] != 0) {
				end++;
			}
			String name = new String(record, 0, end, StandardCharsets.US_ASCII);
			long start = PAYLOAD + u32(record, 32);
			long next = u32(record, 36);
			long size = u32(record, 40);
			if (start < pos + RECORD) {
				throw new IOException("Partition overlaps its header");
			}
			add(p, result, names, name, start, size);
			long after = start + size;
			if (next == 0) {
				if (after < p.length()) {
					boolean ubi = p.length() - after >= 4
						&& Arrays.equals(p.readBytes(after, 4), new byte[] {'U', 'B', 'I', '#'});
					add(p, result, names, ubi ? "flash.ubi" : "payload.bin", after, p.length() - after);
				}
				return List.copyOf(result);
			}
			pos = PAYLOAD + next;
			if (pos < after) {
				throw new IOException("Overlapping or cyclic linked records");
			}
		}
	}

	private static List<Region> tableRegions(ByteProvider p) throws IOException {
		if (p.length() < PAYLOAD + 0x800) {
			throw new IOException("Truncated SafeLoader partition table");
		}
		byte[] data = p.readBytes(PAYLOAD, 0x800);
		int end = 0;
		while (end < data.length && data[end] != 0 && data[end] != (byte) 0xff) {
			end++;
		}
		List<Region> result = new ArrayList<>();
		Set<String> names = new HashSet<>();
		for (String line : new String(data, 0, end, StandardCharsets.US_ASCII).split("\\R")) {
			var match = TABLE.matcher(line);
			if (!match.matches()) {
				throw new IOException("Malformed SafeLoader partition table");
			}
			long start = PAYLOAD + Long.parseLong(match.group(2), 16);
			if (start < PAYLOAD + 0x800) {
				throw new IOException("Partition overlaps table");
			}
			add(p, result, names, match.group(1), start, Long.parseLong(match.group(3), 16));
		}
		result.sort(Comparator.comparingLong(Region::offset));
		long endOfPrevious = PAYLOAD + 0x800;
		for (Region region : result) {
			if (region.offset() < endOfPrevious) {
				throw new IOException("Overlapping SafeLoader partitions");
			}
			endOfPrevious = region.offset() + region.length();
		}
		return List.copyOf(result);
	}

	private static void add(ByteProvider p, List<Region> regions, Set<String> names,
			String name, long offset, long length) throws IOException {
		if (!NAME.matcher(name).matches() || !names.add(name) || length <= 0
				|| offset > p.length() || length > p.length() - offset) {
			throw new IOException("Invalid partition name or extent: " + name);
		}
		regions.add(new Region(name, offset, length));
	}

	static void reverse(byte[] bytes) {
		int left = 0;
		int right = bytes.length - 1;
		while (left < right) {
			byte value = bytes[left];
			bytes[left] = bytes[right];
			bytes[right] = value;
			left++;
			right--;
		}
	}

	private static long u32(byte[] bytes, int offset) {
		return Integer.toUnsignedLong(ByteBuffer.wrap(bytes, offset, 4).getInt());
	}
}
