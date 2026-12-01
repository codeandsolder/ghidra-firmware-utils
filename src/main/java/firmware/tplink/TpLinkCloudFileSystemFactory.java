package firmware.tplink;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.interfaces.RSAPublicKey;

import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRLRoot;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.formats.gfilesystem.factory.GFileSystemFactoryByteProvider;
import ghidra.formats.gfilesystem.factory.GFileSystemProbeByteProvider;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class TpLinkCloudFileSystemFactory implements
		GFileSystemFactoryByteProvider<TpLinkCloudFileSystem>, GFileSystemProbeByteProvider {
	@Override
	public boolean probe(ByteProvider provider, FileSystemService service, TaskMonitor monitor) throws IOException {
		return CloudFirmware.probe(provider);
	}

	@Override
	public TpLinkCloudFileSystem create(FSRLRoot root, ByteProvider provider,
			FileSystemService service, TaskMonitor monitor) throws IOException, CancelledException {
		TpLinkCloudFileSystem fs = new TpLinkCloudFileSystem(root);
		boolean mounted = false;
		try {
			try (provider) {
				RSAPublicKey key = CloudFirmware.publicKey();
				ByteProvider decoded = service.getDerivedByteProviderPush(root.getContainer(), null,
					"tplink-cloud-verified-v1", provider.length(),
					out -> CloudFirmware.decode(provider, key, out, monitor), monitor);
				fs.mount(decoded);
			}
			mounted = true;
			return fs;
		} catch (GeneralSecurityException ex) {
			throw new IOException("Invalid Cloud verification key", ex);
		} finally {
			if (!mounted) {
				fs.close();
			}
		}
	}
}
