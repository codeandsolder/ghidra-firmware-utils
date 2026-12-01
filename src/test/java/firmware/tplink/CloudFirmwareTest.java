package firmware.tplink;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.util.task.TaskMonitor;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class CloudFirmwareTest {
	private static KeyPair keyPair;

	@BeforeAll
	static void generateKey() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		keyPair = generator.generateKeyPair();
	}

	private static byte[] plaintext() {
		byte[] image = new byte[CloudFirmware.PAYLOAD + 96 + 7];
		ByteBuffer b = ByteBuffer.wrap(image);
		b.putInt(image.length);
		b.position(CloudFirmware.PREFIX);
		b.put("fw-type:Cloud\n".getBytes(StandardCharsets.US_ASCII));
		b.position(0x110);
		b.putInt(0x200);
		b.put(HexFormat.of().parseHex("aa554c5e831f534ba1f8f7c918df8fbf7da155aa"));
		b.position(0x254);
		b.put(HexFormat.of().parseHex("aa559dd1a8c88331c969fbbfbcf0d43270c755aa"));
		int base = CloudFirmware.PAYLOAD;
		b.position(base);
		b.put("support-list".getBytes(StandardCharsets.US_ASCII));
		b.position(base + 32);
		b.putInt(44).putInt(48).putInt(4).putInt(123);
		b.position(base + 48);
		b.put("soft-version".getBytes(StandardCharsets.US_ASCII));
		b.position(base + 80);
		b.putInt(92).putInt(0).putInt(4).putInt(456);
		b.put("UBI#abc".getBytes(StandardCharsets.US_ASCII));
		return image;
	}

	private static byte[] signed(boolean encrypted) throws Exception {
		byte[] image = plaintext();
		byte[] salt = new byte[48];
		Arrays.fill(salt, (byte) 0x5a);
		if (encrypted) {
			Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
			cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(salt, 0, 16, "AES"),
				new IvParameterSpec(salt, 16, 16));
			int length = (image.length - CloudFirmware.ENCRYPTED) & ~15;
			byte[] ciphertext = cipher.doFinal(image, CloudFirmware.ENCRYPTED, length);
			System.arraycopy(ciphertext, 0, image, CloudFirmware.ENCRYPTED, length);
		}
		// Only a freshly generated test key is used for signing the synthetic fixture.
		Signature signer = Signature.getInstance("RSASSA-PSS");
		signer.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, salt.length, 1));
		signer.initSign(keyPair.getPrivate(), new SecureRandom() {
			private static final long serialVersionUID = 1L;

			@Override
			public void nextBytes(byte[] bytes) {
				Arrays.fill(bytes, (byte) 0x5a);
			}
		});
		signer.update(image, CloudFirmware.PREFIX, image.length - CloudFirmware.PREFIX);
		byte[] signature = signer.sign();
		CloudFirmware.reverse(signature);
		System.arraycopy(signature, 0, image, CloudFirmware.SIGNATURE, signature.length);
		return image;
	}

	@Test
	void encryptedAndClearImagesAreAuthenticatedAndDecoded() throws Exception {
		for (boolean encrypted : new boolean[] {false, true}) {
			byte[] image = signed(encrypted);
			ByteArrayOutputStream out = new ByteArrayOutputStream();
			CloudFirmware.decode(new ByteArrayProvider(image), (RSAPublicKey) keyPair.getPublic(),
				out, TaskMonitor.DUMMY);
			byte[] decoded = out.toByteArray();
			assertArrayEquals(Arrays.copyOfRange(plaintext(), CloudFirmware.ENCRYPTED, image.length),
				Arrays.copyOfRange(decoded, CloudFirmware.ENCRYPTED, image.length));
			assertEquals(List.of(
				new CloudFirmware.Region("support-list", CloudFirmware.PAYLOAD + 44, 4),
				new CloudFirmware.Region("soft-version", CloudFirmware.PAYLOAD + 92, 4),
				new CloudFirmware.Region("flash.ubi", CloudFirmware.PAYLOAD + 96, 7)),
				CloudFirmware.regions(new ByteArrayProvider(decoded)));
		}
	}

	@Test
	void modifiedCiphertextNeverEmitsPlaintext() throws Exception {
		byte[] image = signed(true);
		image[image.length - 1] ^= 1;
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		assertThrows(IOException.class, () -> CloudFirmware.decode(new ByteArrayProvider(image),
			(RSAPublicKey) keyPair.getPublic(), out, TaskMonitor.DUMMY));
		assertEquals(0, out.size());
	}

	@Test
	void malformedLinkedRecordsRejected() {
		byte[] image = plaintext();
		ByteBuffer.wrap(image).putInt(CloudFirmware.PAYLOAD + 36, 1);
		assertThrows(IOException.class, () -> CloudFirmware.regions(new ByteArrayProvider(image)));
		image[0] ^= 1;
		assertDoesNotThrow(() -> assertFalse(CloudFirmware.probe(new ByteArrayProvider(image))));
	}

	@Test
	void traditionalSafeLoaderTableUsesRelativeOffsets() throws Exception {
		byte[] image = new byte[CloudFirmware.PAYLOAD + 0x820];
		byte[] table = "fwup-ptn kernel base 0x800 size 0x20\t\r\n".getBytes(StandardCharsets.US_ASCII);
		System.arraycopy(table, 0, image, CloudFirmware.PAYLOAD, table.length);
		assertEquals(List.of(new CloudFirmware.Region("kernel", CloudFirmware.PAYLOAD + 0x800, 0x20)),
			CloudFirmware.regions(new ByteArrayProvider(image)));
	}
}
